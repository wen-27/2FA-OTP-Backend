using Infrastructure.Identity;

namespace Infrastructure.Security;

public interface IJwtService
{
    Task<string> GenerateAccessTokenAsync(ApplicationUser user);

    string GenerateRefreshToken();
}
