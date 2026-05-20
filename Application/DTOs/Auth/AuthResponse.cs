namespace Application.DTOs.Auth;

public class AuthResponse
{
    public bool Success { get; set; }

    public string Message { get; set; } = string.Empty;

    public string? AccessToken { get; set; }

    public string? RefreshToken { get; set; }

    public bool RequiresTwoFactor { get; set; }

    public string? TwoFactorToken { get; set; }

    public string? ResetToken { get; set; }
}
