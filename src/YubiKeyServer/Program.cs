using YubiKeyServer;

var builder = WebApplication.CreateBuilder(args);

builder.Services.Configure<ServerSettings>(builder.Configuration.GetSection("WebAuthn"));
builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddSingleton<CertificateFiles>();
builder.Services.AddSingleton<UserStore>();
builder.Services.AddSingleton<CeremonyStore>();

var app = builder.Build();

// capture.html is a development tool, like its endpoints.
if (!app.Environment.IsDevelopment())
    app.Use(async (ctx, next) =>
    {
        if (ctx.Request.Path.StartsWithSegments("/capture.html")) { ctx.Response.StatusCode = 404; return; }
        await next();
    });

app.UseDefaultFiles();
app.UseStaticFiles();
app.MapValidation();
app.MapCapture();

app.Run();

public partial class Program;
