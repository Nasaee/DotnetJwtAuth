using DotnetJwtAuth.Entities;
using Microsoft.EntityFrameworkCore;

namespace DotnetJwtAuth.Data;

public class UserDbContext(DbContextOptions<UserDbContext> options) : DbContext(options)
{
    public DbSet<User> Users { get; set; }
}
