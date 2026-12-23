// Rewrites inside the application (block 37): the value moves from the path the client sent into the argument id, which
// only the bouncer's second look can show AppSec.
using System;
using System.Web;

public class ProofRewrite : IHttpModule
{
    public void Init(HttpApplication app)
    {
        app.BeginRequest += delegate
        {
            Move(app.Context, "~/rw-begin/", "~/params.ashx");
            Move(app.Context, "~/rw-hash/", "~/hash.ashx");
        };
        app.PostAuthorizeRequest += delegate
        {
            Move(app.Context, "~/rw-auth/", "~/params.ashx");
            Move(app.Context, "~/rw-sess/", "~/sess.ashx");
        };
    }

    public void Dispose() { }

    private static void Move(HttpContext c, string prefix, string target)
    {
        string path = c.Request.AppRelativeCurrentExecutionFilePath;
        if (path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            c.RewritePath(target, "", "id=" + Uri.EscapeDataString(path.Substring(prefix.Length)));
    }
}
