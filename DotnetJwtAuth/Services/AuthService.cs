using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using DotnetJwtAuth.Data;
using DotnetJwtAuth.Entities;
using DotnetJwtAuth.Models;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;

namespace DotnetJwtAuth.Services;

public class AuthService(UserDbContext context, IConfiguration configuration) : IAuthService
{
    public async Task<TokenResponseDto?> LoginAsync(UserDto request)
    {
        var user = await context.Users.FirstOrDefaultAsync(u => u.Username == request.Username);

        if (user is null)
        {
            return null;
        }

        // Verify password ที่ user กรอก เทียบกับ hash ที่เก็บไว้
        if (
            new PasswordHasher<User>().VerifyHashedPassword(
                user,
                user.PasswordHash,
                request.Password
            ) == PasswordVerificationResult.Failed
        )
        {
            return null;
        }

        return await CreateTokenResponse(user);
    }

    private async Task<TokenResponseDto> CreateTokenResponse(User? user)
    {
        return new TokenResponseDto
        {
            AccessToken = CreateToken(user),
            RefreshToken = await GenerateAndSaveRefreshTokenAsync(user),
        };
    }

    public async Task<User?> RegisterAsync(UserDto request)
    {
        if (await context.Users.AnyAsync(u => u.Username == request.Username))
        {
            return null;
        }
        var user = new User();
        // สร้าง PasswordHasher สำหรับ User
        // Hash password แบบ secure (bcrypt-ish)
        var hasdedPassword = new PasswordHasher<User>().HashPassword(user, request.Password);

        // เซ็ต username
        user.Username = request.Username;

        // เก็บ password ที่ hash แล้ว (ไม่เก็บ plain text!)
        user.PasswordHash = hasdedPassword;

        context.Users.Add(user);
        await context.SaveChangesAsync();

        // ส่ง user กลับ (ปกติ production ไม่ควรส่ง PasswordHash)
        return user;
    }

    public async Task<TokenResponseDto?> RefreshTokensAsync(RefreshTokenRequestDto request)
    {
        var user = await ValidateRefreshTokenAsync(request.UserId, request.RefreshToken);
        if (user is null)
            return null;
        return await CreateTokenResponse(user);
    }

    private async Task<User?> ValidateRefreshTokenAsync(Guid userId, string refreshToken)
    {
        var user = await context.Users.FindAsync(userId);
        if (
            user is null
            || user.RefreshToken != refreshToken
            || user.RefreshTokenExpiryTime <= DateTime.UtcNow
        )
        {
            return null;
        }

        return user;
    }

    private string GenerateRefreshToken()
    {
        var randomNumber = new byte[32];
        // ใช้ using เพราะ RandomNumberGenerator ใช้ resource ของ OS และต้องถูก “ปิด/คืน” หลังใช้งาน
        using var rng = RandomNumberGenerator.Create();
        rng.GetBytes(randomNumber);
        return Convert.ToBase64String(randomNumber);
    }

    private async Task<string> GenerateAndSaveRefreshTokenAsync(User user)
    {
        var refreshToken = GenerateRefreshToken();
        user.RefreshToken = refreshToken;
        user.RefreshTokenExpiryTime = DateTime.UtcNow.AddDays(7);
        await context.SaveChangesAsync();
        return refreshToken;
    }

    private string CreateToken(User user)
    {
        // Claims = ข้อมูลที่ฝังอยู่ใน token
        // เช่น Username, Role, UserId
        var claims = new List<Claim>
        {
            new Claim(ClaimTypes.Name, user.Username),
            new Claim(ClaimTypes.NameIdentifier, user.Id.ToString()),
            new Claim(ClaimTypes.Role, user.Role),
        };

        // ดึง secret key จาก appsettings.json
        // AppSettings:Token
        var key = new SymmetricSecurityKey(
            Encoding.UTF8.GetBytes(configuration.GetValue<string>("AppSettings:SecretKey")!)
        );

        // สร้าง credentials สำหรับ sign token
        // ใช้ HMAC + SHA512
        var creds = new SigningCredentials(key, SecurityAlgorithms.HmacSha512);

        // สร้าง JWT token object
        var tokenDescriptor = new JwtSecurityToken(
            issuer: configuration.GetValue<string>("AppSettings:Issuer"), // or configuration["AppSettings:Issuer"],
            audience: configuration.GetValue<string>("AppSettings:Audience"), // or audience: configuration["AppSettings:Audience"],
            claims: claims, // ใส่ claims
            expires: DateTime.UtcNow.AddDays(1), // อายุ token 1 วัน
            signingCredentials: creds // key สำหรับ sign
        );

        // แปลง JwtSecurityToken → string
        return new JwtSecurityTokenHandler().WriteToken(tokenDescriptor);
    }
}
