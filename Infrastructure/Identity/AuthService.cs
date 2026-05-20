using System.Security.Cryptography;
using System.Text.Encodings.Web;
using Application.DTOs.Auth;
using Application.Interfaces;
using Infrastructure.Data;
using Infrastructure.Security;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using QRCoder;

namespace Infrastructure.Identity;

public class AuthService : IAuthService
{
    private readonly UserManager<ApplicationUser> _userManager;
    private readonly SignInManager<ApplicationUser> _signInManager;
    private readonly IJwtService _jwtService;
    private readonly IEmailService _emailService;
    private readonly IAuditService _auditService;
    private readonly AppDbContext _context;
    private readonly IConfiguration _configuration;
    private readonly IHttpContextAccessor _httpContextAccessor;

    public AuthService(
        UserManager<ApplicationUser> userManager,
        SignInManager<ApplicationUser> signInManager,
        IJwtService jwtService,
        IEmailService emailService,
        IAuditService auditService,
        AppDbContext context,
        IConfiguration configuration,
        IHttpContextAccessor httpContextAccessor)
    {
        _userManager = userManager;
        _signInManager = signInManager;
        _jwtService = jwtService;
        _emailService = emailService;
        _auditService = auditService;
        _context = context;
        _configuration = configuration;
        _httpContextAccessor = httpContextAccessor;
    }

    public async Task<AuthResponse> RegisterAsync(RegisterRequest request)
    {
        if (request.Password != request.ConfirmPassword)
            return new AuthResponse { Success = false, Message = "Las contraseñas no coinciden." };

        var existingUser = await _userManager.FindByEmailAsync(request.Email);

        if (existingUser is not null)
            return new AuthResponse { Success = false, Message = "El correo ya está registrado." };

        var user = new ApplicationUser
        {
            FullName = request.FullName,
            UserName = request.Email,
            Email = request.Email
        };

        var result = await _userManager.CreateAsync(user, request.Password);

        if (!result.Succeeded)
        {
            return new AuthResponse
            {
                Success = false,
                Message = string.Join(", ", result.Errors.Select(e => e.Description))
            };
        }

        await _userManager.AddToRoleAsync(user, "User");

        var token = await _userManager.GenerateEmailConfirmationTokenAsync(user);

        var httpRequest = _httpContextAccessor.HttpContext?.Request;
        var apiBaseUrl = httpRequest is null
            ? _configuration["App:BaseUrl"] ?? "http://localhost:5140"
            : $"{httpRequest.Scheme}://{httpRequest.Host}";
        var confirmationLink =
            $"{apiBaseUrl}/api/auth/confirm-email?userId={UrlEncoder.Default.Encode(user.Id)}&token={UrlEncoder.Default.Encode(token)}";

        await _emailService.SendEmailAsync(
            user.Email!,
            "Confirma tu cuenta",
            $@"
<h2>Confirma tu cuenta</h2>
<p>Haz clic en el siguiente enlace:</p>
<a href=""{confirmationLink}"">Confirmar email</a>
"
        );

        await _auditService.LogAsync("REGISTER", true, user.Id);

        return new AuthResponse
        {
            Success = true,
            Message = "Usuario registrado. Revisa tu correo para confirmar la cuenta."
        };
    }

    public async Task<AuthResponse> ConfirmEmailAsync(string userId, string token)
    {
        var user = await _userManager.FindByIdAsync(userId);

        if (user is null)
            return new AuthResponse { Success = false, Message = "Usuario no encontrado." };

        var normalizedToken = token.Contains('%')
            ? Uri.UnescapeDataString(token)
            : token;

        normalizedToken = normalizedToken.Replace(' ', '+');

        var result = await _userManager.ConfirmEmailAsync(user, normalizedToken);

        await _auditService.LogAsync("CONFIRM_EMAIL", result.Succeeded, user.Id);

        return new AuthResponse
        {
            Success = result.Succeeded,
            Message = result.Succeeded ? "Email confirmado correctamente." : "Token inválido."
        };
    }

    public async Task<AuthResponse> LoginAsync(LoginRequest request)
    {
        var user = await _userManager.FindByEmailAsync(request.Email);

        if (user is null)
            return new AuthResponse { Success = false, Message = "Credenciales inválidas." };

        if (!await _userManager.IsEmailConfirmedAsync(user))
            return new AuthResponse { Success = false, Message = "Debes confirmar tu email antes de iniciar sesión." };

        var result = await _signInManager.CheckPasswordSignInAsync(
            user,
            request.Password,
            lockoutOnFailure: true
        );

        if (result.IsLockedOut)
        {
            await _auditService.LogAsync("LOGIN_LOCKED", false, user.Id);
            return new AuthResponse { Success = false, Message = "Usuario bloqueado temporalmente." };
        }

        if (!result.Succeeded)
        {
            await _auditService.LogAsync("LOGIN_FAILED", false, user.Id);
            return new AuthResponse { Success = false, Message = "Credenciales inválidas." };
        }

        if (await _userManager.GetTwoFactorEnabledAsync(user))
        {
            return new AuthResponse
            {
                Success = true,
                Message = "Se requiere código 2FA.",
                RequiresTwoFactor = true
            };
        }

        var accessToken = await _jwtService.GenerateAccessTokenAsync(user);
        var refreshToken = await CreateRefreshTokenAsync(user);

        await _auditService.LogAsync("LOGIN_SUCCESS", true, user.Id);

        return new AuthResponse
        {
            Success = true,
            Message = "Login correcto.",
            AccessToken = accessToken,
            RefreshToken = refreshToken
        };
    }

    public async Task<AuthResponse> VerifyTwoFactorAsync(VerifyTwoFactorRequest request)
    {
        var user = await _userManager.FindByEmailAsync(request.Email);

        if (user is null)
            return new AuthResponse { Success = false, Message = "Usuario no encontrado." };

        var isValid = await _userManager.VerifyTwoFactorTokenAsync(
            user,
            _userManager.Options.Tokens.AuthenticatorTokenProvider,
            request.Code
        );

        if (!isValid)
        {
            await _auditService.LogAsync("2FA_FAILED", false, user.Id);
            return new AuthResponse { Success = false, Message = "Código 2FA inválido." };
        }

        var accessToken = await _jwtService.GenerateAccessTokenAsync(user);
        var refreshToken = await CreateRefreshTokenAsync(user);

        await _auditService.LogAsync("2FA_SUCCESS", true, user.Id);

        return new AuthResponse
        {
            Success = true,
            Message = "2FA verificado correctamente.",
            AccessToken = accessToken,
            RefreshToken = refreshToken
        };
    }

    public async Task<AuthResponse> ForgotPasswordAsync(ForgotPasswordRequest request)
    {
        var user = await _userManager.FindByEmailAsync(request.Email);

        if (user is null)
        {
            return new AuthResponse
            {
                Success = true,
                Message = "Si el correo existe, se enviará un código."
            };
        }

        var previousOtps = await _context.PasswordResetOtps
            .Where(x => x.UserId == user.Id && !x.IsUsed)
            .ToListAsync();

        foreach (var previousOtp in previousOtps)
        {
            previousOtp.IsUsed = true;
        }

        var code = GenerateOtpCode();

        var otp = new PasswordResetOtp
        {
            UserId = user.Id,
            Code = code,
            ExpiresAt = DateTime.UtcNow.AddMinutes(10),
            IsUsed = false
        };

        _context.PasswordResetOtps.Add(otp);
        await _context.SaveChangesAsync();

        await _emailService.SendEmailAsync(
            user.Email!,
            "Código para restablecer contraseña",
            $@"
<h2>Recuperación de contraseña</h2>
<p>Tu código de recuperación es:</p>
<h1>{code}</h1>
<p>Este código vence en 10 minutos.</p>
"
        );

        await _auditService.LogAsync("FORGOT_PASSWORD", true, user.Id);

        return new AuthResponse
        {
            Success = true,
            Message = "Si el correo existe, se enviará un código."
        };
    }

    public async Task<AuthResponse> ResetPasswordAsync(ResetPasswordRequest request)
    {
        var user = await _userManager.FindByEmailAsync(request.Email);

        if (user is null)
            return new AuthResponse { Success = false, Message = "Código inválido o expirado." };

        var otp = await _context.PasswordResetOtps
            .Where(x =>
                x.UserId == user.Id &&
                x.Code == request.Code &&
                !x.IsUsed &&
                x.ExpiresAt > DateTime.UtcNow)
            .OrderByDescending(x => x.CreatedAt)
            .FirstOrDefaultAsync();

        if (otp is null)
        {
            await _auditService.LogAsync("RESET_PASSWORD_FAILED", false, user.Id);
            return new AuthResponse { Success = false, Message = "Código inválido o expirado." };
        }

        var resetToken = await _userManager.GeneratePasswordResetTokenAsync(user);

        var result = await _userManager.ResetPasswordAsync(
            user,
            resetToken,
            request.NewPassword
        );

        if (!result.Succeeded)
        {
            return new AuthResponse
            {
                Success = false,
                Message = string.Join(", ", result.Errors.Select(e => e.Description))
            };
        }

        otp.IsUsed = true;
        await _context.SaveChangesAsync();

        await _auditService.LogAsync("RESET_PASSWORD_SUCCESS", true, user.Id);

        return new AuthResponse { Success = true, Message = "Contraseña actualizada correctamente." };
    }

    public async Task<AuthResponse> RefreshTokenAsync(RefreshTokenRequest request)
    {
        var user = await _context.Users
            .Include(x => x.RefreshTokens)
            .FirstOrDefaultAsync(u =>
                u.RefreshTokens.Any(rt => rt.Token == request.RefreshToken)
            );

        if (user is null)
            return new AuthResponse { Success = false, Message = "Refresh token inválido." };

        var storedToken = user.RefreshTokens
            .FirstOrDefault(rt => rt.Token == request.RefreshToken);

        if (storedToken is null || storedToken.IsRevoked || storedToken.ExpiresAt < DateTime.UtcNow)
            return new AuthResponse { Success = false, Message = "Refresh token inválido o expirado." };

        storedToken.IsRevoked = true;

        var newAccessToken = await _jwtService.GenerateAccessTokenAsync(user);
        var newRefreshToken = await CreateRefreshTokenAsync(user);

        await _context.SaveChangesAsync();

        await _auditService.LogAsync("REFRESH_TOKEN", true, user.Id);

        return new AuthResponse
        {
            Success = true,
            Message = "Token renovado correctamente.",
            AccessToken = newAccessToken,
            RefreshToken = newRefreshToken
        };
    }

    public async Task<AuthResponse> LogoutAsync(LogoutRequest request)
    {
        var token = await _context.RefreshTokens
            .FirstOrDefaultAsync(x => x.Token == request.RefreshToken);

        if (token is null)
            return new AuthResponse { Success = false, Message = "Refresh token no encontrado." };

        token.IsRevoked = true;

        await _context.SaveChangesAsync();

        await _auditService.LogAsync("LOGOUT", true, token.UserId);

        return new AuthResponse { Success = true, Message = "Sesión cerrada correctamente." };
    }

    public async Task<EnableTwoFactorResponse> GenerateTwoFactorSetupAsync(string userId)
    {
        var user = await _userManager.FindByIdAsync(userId);

        if (user is null)
            throw new Exception("Usuario no encontrado.");

        var key = await _userManager.GetAuthenticatorKeyAsync(user);

        if (string.IsNullOrEmpty(key))
        {
            await _userManager.ResetAuthenticatorKeyAsync(user);
            key = await _userManager.GetAuthenticatorKeyAsync(user);
        }

        var issuer = "AuthBackend";

        var authenticatorUri =
            $"otpauth://totp/{Uri.EscapeDataString(issuer)}:{Uri.EscapeDataString(user.Email!)}" +
            $"?secret={key}&issuer={Uri.EscapeDataString(issuer)}&digits=6";

        using var qrGenerator = new QRCodeGenerator();
        using var qrCodeData = qrGenerator.CreateQrCode(authenticatorUri, QRCodeGenerator.ECCLevel.Q);
        using var qrCode = new PngByteQRCode(qrCodeData);

        var qrCodeBytes = qrCode.GetGraphic(20);
        var qrCodeBase64 = Convert.ToBase64String(qrCodeBytes);

        return new EnableTwoFactorResponse
        {
            SharedKey = key!,
            AuthenticatorUri = authenticatorUri,
            QrCodeBase64 = $"data:image/png;base64,{qrCodeBase64}"
        };
    }

    public async Task<AuthResponse> EnableTwoFactorAsync(string userId, string code)
    {
        var user = await _userManager.FindByIdAsync(userId);

        if (user is null)
            return new AuthResponse { Success = false, Message = "Usuario no encontrado." };

        var isValid = await _userManager.VerifyTwoFactorTokenAsync(
            user,
            _userManager.Options.Tokens.AuthenticatorTokenProvider,
            code
        );

        if (!isValid)
            return new AuthResponse { Success = false, Message = "Código 2FA inválido." };

        await _userManager.SetTwoFactorEnabledAsync(user, true);

        await _auditService.LogAsync("ENABLE_2FA", true, user.Id);

        return new AuthResponse { Success = true, Message = "2FA activado correctamente." };
    }

    public async Task<AuthResponse> DisableTwoFactorAsync(string userId, string code)
    {
        var user = await _userManager.FindByIdAsync(userId);

        if (user is null)
            return new AuthResponse { Success = false, Message = "Usuario no encontrado." };

        var isValid = await _userManager.VerifyTwoFactorTokenAsync(
            user,
            _userManager.Options.Tokens.AuthenticatorTokenProvider,
            code
        );

        if (!isValid)
            return new AuthResponse { Success = false, Message = "Código 2FA inválido." };

        await _userManager.SetTwoFactorEnabledAsync(user, false);
        await _userManager.ResetAuthenticatorKeyAsync(user);

        await _auditService.LogAsync("DISABLE_2FA", true, user.Id);

        return new AuthResponse { Success = true, Message = "2FA desactivado correctamente." };
    }

    private async Task<string> CreateRefreshTokenAsync(ApplicationUser user)
    {
        var refreshToken = new RefreshToken
        {
            Token = _jwtService.GenerateRefreshToken(),
            UserId = user.Id,
            ExpiresAt = DateTime.UtcNow.AddDays(7)
        };

        _context.RefreshTokens.Add(refreshToken);

        await _context.SaveChangesAsync();

        return refreshToken.Token;
    }

    private static string GenerateOtpCode()
    {
        return RandomNumberGenerator.GetInt32(100000, 999999).ToString();
    }
}
