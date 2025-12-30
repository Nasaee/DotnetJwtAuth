// ใช้สำหรับสร้างและอ่าน JWT (Json Web Token)
using System.IdentityModel.Tokens.Jwt;
// ใช้สำหรับ Claim (ข้อมูลที่ฝังอยู่ใน token เช่น username, role)
using System.Security.Claims;
// ใช้เข้ารหัส string → byte[] (ตอนสร้าง secret key)
using System.Text;
// Entity ของ User (เก็บ Username, PasswordHash)
using DotnetJwtAuth.Entities;
// DTO สำหรับรับข้อมูลจาก client (Username, Password)
using DotnetJwtAuth.Models;
using DotnetJwtAuth.Services;
using Microsoft.AspNetCore.Authorization;
// ใช้ PasswordHasher ของ ASP.NET (hash / verify password)
using Microsoft.AspNetCore.Identity;
// Controller, Route, ActionResult
using Microsoft.AspNetCore.Mvc;
using Microsoft.Identity.Client;
// ใช้สร้าง key และ sign JWT
using Microsoft.IdentityModel.Tokens;

namespace DotnetJwtAuth.Controllers
{
    // Route หลัก: /api/auth
    [Route("api/[controller]")]
    [ApiController]
    // Primary constructor (C# 12)
    // IConfiguration ถูก Inject มาจาก DI container
    public class AuthController(IAuthService authService) : ControllerBase
    {
        // POST /api/auth/register
        [HttpPost("register")]
        public async Task<ActionResult<UserResponseDto>> Register(UserDto request)
        {
            var user = await authService.RegisterAsync(request);
            if (user is null)
                return BadRequest("User already exist");

            var response = new UserResponseDto { Id = user.Id, Username = user.Username };

            return Ok(response);
        }

        // POST /api/auth/login
        [HttpPost("login")]
        public async Task<ActionResult<TokenResponseDto>> Login([FromBody] UserDto request)
        {
            var token = await authService.LoginAsync(request);
            if (token is null)
                return BadRequest("Invalid username or password");
            // ส่ง token กลับไปให้ client
            return Ok(token);
        }

        [HttpPost("refresh-token")]
        public async Task<ActionResult<TokenResponseDto>> RefreshToken(
            RefreshTokenRequestDto request
        )
        {
            var result = await authService.RefreshTokensAsync(request);
            if (result is null || result.AccessToken is null || result.RefreshToken is null)
            {
                return Unauthorized("Invalid refresh token.");
            }
            return Ok(result);
        }

        [Authorize]
        [HttpGet]
        public IActionResult AuthenicatedOnlyEndpoint()
        {
            return Ok("You are authenticated!");
        }

        [Authorize(Roles = "Admin")] // user can add more: "Admin,Staff"
        [HttpGet("admin-only")]
        public IActionResult AdminOnlyEndpoint()
        {
            return Ok("You are admin!");
        }
    }
}
