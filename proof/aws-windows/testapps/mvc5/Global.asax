<%@ Application Language="C#" %>
<%@ Import Namespace="System.Web.Mvc" %>
<%@ Import Namespace="System.Web.Routing" %>
<script runat="server">
    void Application_Start()
    {
        RouteTable.Routes.MapRoute("default", "{controller}/{action}", new { controller = "Home", action = "Index" });
    }
</script>
