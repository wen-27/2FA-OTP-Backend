using System.ComponentModel.DataAnnotations;

namespace Application.DTOs.Auth;

public class LogoutRequest
{
    [Required(ErrorMessage = "El refresh token es obligatorio.")]
    public string RefreshToken { get; set; } = string.Empty;
}
