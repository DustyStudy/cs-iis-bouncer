// WCF webHttp test (live-test plan app 5): POST /Svc.svc with a bare XML <Item><x>..</x></Item> body.
using System.Runtime.Serialization;
using System.ServiceModel;
using System.ServiceModel.Web;

[DataContract(Namespace = "")]
public class Item
{
    [DataMember] public string x;
}

[ServiceContract]
public class WcfSvc
{
    [OperationContract]
    [WebInvoke(Method = "POST", UriTemplate = "", BodyStyle = WebMessageBodyStyle.Bare, RequestFormat = WebMessageFormat.Xml)]
    public string Post(Item x) { return x == null ? "null" : x.x; }
}
