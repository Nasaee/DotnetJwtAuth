namespace DotnetJwtAuth.Entities;

public class User
{
    // Guid example: 9f6c2c51-6f42-4d42-9a1b-94e9b2c45f31
    public Guid Id { get; set; }
    public string Username { get; set; } = string.Empty;
    public string PasswordHash { get; set; } = string.Empty;
    public string Role { get; set; } = string.Empty;
    public string? RefreshToken { get; set; }
    public DateTime? RefreshTokenExpiryTime { get; set; }
}
