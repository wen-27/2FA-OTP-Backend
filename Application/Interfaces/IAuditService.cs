namespace Application.Interfaces;

public interface IAuditService
{
    Task LogAsync(
        string action,
        bool success,
        string? userId = null,
        string? ipAddress = null,
        string? userAgent = null
    );
}