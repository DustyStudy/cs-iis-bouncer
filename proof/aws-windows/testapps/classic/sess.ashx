<%@ WebHandler Language="C#" Class="SessHandler" %>
// Holds the session's exclusive lock while it runs (block 37: a request refused late must not keep it).
using System.Web;
using System.Web.SessionState;

public class SessHandler : IHttpHandler, IRequiresSessionState
{
    public bool IsReusable { get { return true; } }

    public void ProcessRequest(HttpContext c)
    {
        c.Session["n"] = 1;
        c.Response.ContentType = "text/plain";
        c.Response.Write("session ok");
    }
}
