using System.ComponentModel.DataAnnotations;

namespace Application.DTOs.Auth;

public class ForgotPasswordRequest
{
    [Required(ErrorMessage = "El email es obligatorio.")]
    [RegularExpression(@"^[^@\s]+@[^@\s]+\.[^@\s]+$", ErrorMessage = "El email no tiene un formato válido.")]
    public string Email { get; set; } = string.Empty;
}
