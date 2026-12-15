// Classic MVC 5 test app (live-test plan app 2): JsonValueProviderFactory (on by default) binds the JSON body.
using System.Web.Mvc;

public class Model
{
    public string VMwareSSOToken { get; set; }
}

public class HomeController : Controller
{
    public ActionResult Index() { return Content("mvc5 ok"); }

    [HttpPost]
    public ActionResult Json(Model m) { return Content("token=" + (m == null ? "" : m.VMwareSSOToken)); }
}
