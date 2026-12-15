<%@ WebHandler Language="C#" Class="ParamsHandler" %>
// WebForms/IHttpHandler test (live-test plan app 3): the three ASP.NET views of "id", plus the pool bitness.
using System;
using System.Web;

public class ParamsHandler : IHttpHandler
{
    public bool IsReusable { get { return true; } }

    public void ProcessRequest(HttpContext c)
    {
        c.Response.ContentType = "text/plain";
        c.Response.Write("params=" + c.Request.Params["id"] + "\nform=" + c.Request.Form["id"] +
            "\nquery=" + c.Request.QueryString["id"] + "\nbits=" + (IntPtr.Size * 8) + "\n");
    }
}
