using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using NotesApi.Contracts;
using NotesApi.Data;
using NotesApi.Models;
using NotesApi.Services;

var builder = WebApplication.CreateBuilder(args);

var connectionString = builder.Configuration.GetConnectionString("DefaultConnection")
    ?? "Data Source=notes.db";

builder.Services.AddDbContext<AppDbContext>(options =>
    options.UseSqlite(connectionString));

builder.Services.AddScoped<IPasswordHasher<User>, PasswordHasher<User>>();
builder.Services.AddScoped<JwtTokenService>();

builder.Services.AddCors(options =>
{
    options.AddDefaultPolicy(policy =>
    {
        policy.AllowAnyOrigin()
              .AllowAnyMethod()
              .AllowAnyHeader();
    });
});

var jwtKey = builder.Configuration["Jwt:Key"] ?? "SuperSecretDevelopmentKeyAtLeast32CharactersLong!";
var jwtIssuer = builder.Configuration["Jwt:Issuer"] ?? "NotesApi";
var jwtAudience = builder.Configuration["Jwt:Audience"] ?? "NotesApiUsers";

builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options =>
    {
        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidateAudience = true,
            ValidateLifetime = true,
            ValidateIssuerSigningKey = true,
            ValidIssuer = jwtIssuer,
            ValidAudience = jwtAudience,
            IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(jwtKey))
        };
    });

builder.Services.AddAuthorization();

var app = builder.Build();

using (var scope = app.Services.CreateScope())
{
    var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
    db.Database.EnsureCreated();
}

app.UseHttpsRedirection();
app.UseCors();
app.UseStaticFiles();
app.UseAuthentication();
app.UseAuthorization();

static int? GetUserId(ClaimsPrincipal user)
{
    var idValue = user.FindFirstValue(ClaimTypes.NameIdentifier)
        ?? user.FindFirstValue(JwtRegisteredClaimNames.Sub)
        ?? user.FindFirstValue("sub");
    return int.TryParse(idValue, out var id) ? id : null;
}

app.MapPost("/register", async (AuthRequest request, AppDbContext db, IPasswordHasher<User> hasher) =>
{
    try
    {
        if (string.IsNullOrWhiteSpace(request.Email) || string.IsNullOrWhiteSpace(request.Password))
            return Results.BadRequest("Email and password are required.");

        var normalizedEmail = request.Email.Trim().ToLowerInvariant();
        var exists = await db.Users.AnyAsync(u => u.Email == normalizedEmail);
        if (exists)
            return Results.Conflict("User with this email already exists.");

        var user = new User { Email = normalizedEmail };
        user.PasswordHash = hasher.HashPassword(user, request.Password);

        db.Users.Add(user);
        await db.SaveChangesAsync();

        return Results.StatusCode(StatusCodes.Status201Created);
    }
    catch (Exception ex)
    {
        return Results.Problem(detail: ex.Message, statusCode: 500);
    }
});

app.MapPost("/login", async (AuthRequest request, AppDbContext db, IPasswordHasher<User> hasher, JwtTokenService jwtService) =>
{
    try
    {
        var normalizedEmail = request.Email.Trim().ToLowerInvariant();
        var user = await db.Users.SingleOrDefaultAsync(u => u.Email == normalizedEmail);
        if (user is null)
            return Results.Unauthorized();

        var verifyResult = hasher.VerifyHashedPassword(user, user.PasswordHash, request.Password);
        if (verifyResult == PasswordVerificationResult.Failed)
            return Results.Unauthorized();

        var token = jwtService.GenerateToken(user);
        return Results.Ok(token);
    }
    catch (Exception ex)
    {
        return Results.Problem(detail: ex.Message, statusCode: 500);
    }
});

app.MapGet("/notes", [Authorize] async (ClaimsPrincipal principal, AppDbContext db) =>
{
    var userId = GetUserId(principal);
    if (userId is null) return Results.Unauthorized();

    var notes = await db.Notes
        .Where(n => n.UserId == userId.Value)
        .Select(n => new NoteResponse(n.Id, n.Content))
        .ToListAsync();

    return Results.Ok(notes);
});

app.MapGet("/notes/{id:int}", [Authorize] async (int id, ClaimsPrincipal principal, AppDbContext db) =>
{
    var userId = GetUserId(principal);
    if (userId is null) return Results.Unauthorized();

    var note = await db.Notes.FindAsync(id);
    if (note is null) return Results.NotFound();
    if (note.UserId != userId.Value) return Results.Forbid();

    return Results.Ok(new NoteResponse(note.Id, note.Content));
});

app.MapPost("/notes", [Authorize] async (NoteRequest request, ClaimsPrincipal principal, AppDbContext db) =>
{
    var userId = GetUserId(principal);
    if (userId is null) return Results.Unauthorized();

    var note = new Note
    {
        Content = request.Content,
        UserId = userId.Value
    };

    db.Notes.Add(note);
    await db.SaveChangesAsync();

    var response = new NoteResponse(note.Id, note.Content);
    return Results.Created($"/notes/{note.Id}", response);
});

app.MapPut("/notes/{id:int}", [Authorize] async (int id, NoteRequest request, ClaimsPrincipal principal, AppDbContext db) =>
{
    var userId = GetUserId(principal);
    if (userId is null) return Results.Unauthorized();

    var note = await db.Notes.FindAsync(id);
    if (note is null) return Results.NotFound();
    if (note.UserId != userId.Value) return Results.Forbid();

    note.Content = request.Content;
    await db.SaveChangesAsync();

    return Results.NoContent();
});

app.MapDelete("/notes/{id:int}", [Authorize] async (int id, ClaimsPrincipal principal, AppDbContext db) =>
{
    var userId = GetUserId(principal);
    if (userId is null) return Results.Unauthorized();

    var note = await db.Notes.FindAsync(id);
    if (note is null) return Results.NotFound();
    if (note.UserId != userId.Value) return Results.Forbid();

    db.Notes.Remove(note);
    await db.SaveChangesAsync();

    return Results.NoContent();
});

app.Run();