namespace NotesApi.Contracts;

public record AuthRequest(string Email, string Password);
public record NoteRequest(string Content);
public record NoteResponse(int Id, string Content);
