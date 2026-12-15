<%@ WebService Language="C#" Class="AsmxSvc" %>
// ASMX test (live-test plan app 4): SOAP 1.1 and 1.2 Echo.
using System.Web.Services;

[WebService(Namespace = "http://tempuri.org/")]
public class AsmxSvc : WebService
{
    [WebMethod]
    public string Echo(string s) { return s; }
}
