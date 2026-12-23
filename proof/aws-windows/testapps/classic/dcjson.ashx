<%@ WebHandler Language="C#" Class="DcJsonHandler" %>
// Reads the body with DataContractJsonSerializer, which takes UTF-16 without a byte-order mark (block 39).
using System.Runtime.Serialization.Json;
using System.Web;

public class DcJsonHandler : IHttpHandler
{
    public class Token { public string VMwareSSOToken; }

    public bool IsReusable { get { return true; } }

    public void ProcessRequest(HttpContext c)
    {
        Token t = (Token)new DataContractJsonSerializer(typeof(Token)).ReadObject(c.Request.InputStream);
        c.Response.ContentType = "text/plain";
        c.Response.Write("token=" + t.VMwareSSOToken);
    }
}
