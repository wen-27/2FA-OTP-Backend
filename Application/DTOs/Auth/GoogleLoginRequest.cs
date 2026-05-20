using System.ComponentModel.DataAnnotations;

namespace Application.DTOs.Auth;

public class GoogleLoginRequest
{
    [Required(ErrorMessage = "El ID Token de Google es obligatorio.")]
    public string IdToken { get; set; } = string.Empty;
}
