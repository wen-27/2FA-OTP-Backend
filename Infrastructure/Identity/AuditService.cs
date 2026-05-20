using Application.Interfaces;
using Infrastructure.Data;

namespace Infrastructure.Identity;

public class AuditService : IAuditService
{
    private readonly AppDbContext _context;

    public AuditService(AppDbContext context)
    {
        _context = context;
    }

    public async Task LogAsync(
        string action,
        bool success,
        string? userId = null,
        string? ipAddress = null,
        string? userAgent = null)
    {
        var log = new AuditLog
        {
            Action = action,
            Success = success,
            UserId = userId,
            IpAddress = ipAddress,
            UserAgent = userAgent
        };

        _context.AuditLogs.Add(log);

        await _context.SaveChangesAsync();
    }
}