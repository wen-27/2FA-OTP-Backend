using Application.DTOs.Auth;

namespace Application.Interfaces;

public interface IAuthService
{
    Task<AuthResponse> RegisterAsync(RegisterRequest request);

    Task<AuthResponse> ConfirmEmailAsync(string userId, string token);

    Task<AuthResponse> LoginAsync(LoginRequest request);

    Task<AuthResponse> VerifyTwoFactorAsync(VerifyTwoFactorRequest request);

    Task<AuthResponse> ForgotPasswordAsync(ForgotPasswordRequest request);

    Task<AuthResponse> ResetPasswordAsync(ResetPasswordRequest request);

    Task<AuthResponse> RefreshTokenAsync(RefreshTokenRequest request);

    Task<AuthResponse> LogoutAsync(LogoutRequest request);

    Task<AuthResponse> GoogleLoginAsync(GoogleLoginRequest request);

    Task<EnableTwoFactorResponse> GenerateTwoFactorSetupAsync(string userId);

    Task<AuthResponse> EnableTwoFactorAsync(string userId, string code);

    Task<AuthResponse> DisableTwoFactorAsync(string userId, string code);
}