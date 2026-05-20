using System.ComponentModel.DataAnnotations;

namespace Application.DTOs.Auth;

public class VerifyTwoFactorRequest
{
    [Required(ErrorMessage = "El email es obligatorio.")]
    [RegularExpression(@"^[^@\s]+@[^@\s]+\.[^@\s]+$", ErrorMessage = "El email no tiene un formato válido.")]
    public string Email { get; set; } = string.Empty;

    [Required(ErrorMessage = "El código es obligatorio.")]
    [RegularExpression(@"^\d{6}$", ErrorMessage = "El código debe tener 6 dígitos.")]
    public string Code { get; set; } = string.Empty;
}
