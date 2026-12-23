<%@ WebHandler Language="C#" Class="HashHandler" %>
// The body as the application gets it, as "<length> <SHA-256>" (blocks 36 and 38).
using System;
using System.IO;
using System.Security.Cryptography;
using System.Web;

public class HashHandler : IHttpHandler
{
    public bool IsReusable { get { return true; } }

    public void ProcessRequest(HttpContext c)
    {
        c.Response.ContentType = "text/plain";
        using (SHA256 sha = SHA256.Create())
        {
            Stream body = c.Request.InputStream;
            string hash = BitConverter.ToString(sha.ComputeHash(body)).Replace("-", "").ToLowerInvariant();
            c.Response.Write(body.Length + " " + hash);
        }
    }
}
