// ASP.NET Core test app (live-test plan app 1): MVC [FromBody]/[FromForm] and a minimal API, each echoing the field its rule targets.
using Microsoft.AspNetCore.Mvc;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddControllers();
var app = builder.Build();
app.MapControllers();
app.MapGet("/", () => "core ok");
app.MapPost("/min", (Model m) => "token=" + m.VMwareSSOToken);
// The body as the application gets it, as "<length> <SHA-256>" (block 38).
app.MapPost("/hash", async (HttpRequest r) =>
{
    using var body = new MemoryStream();
    await r.Body.CopyToAsync(body);
    return body.Length + " " + Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(body.ToArray())).ToLowerInvariant();
});
app.Run();

public class Model
{
    public string? VMwareSSOToken { get; set; }
}

public class HomeController : ControllerBase
{
    [HttpPost("home/json")]
    public string Json([FromBody] Model m) => "token=" + m.VMwareSSOToken;

    [HttpPost("home/form")]
    public string Form([FromForm] string cmd) => "cmd=" + cmd;
}
