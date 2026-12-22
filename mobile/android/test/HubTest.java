package lab.aegis.assist;
public class HubTest {
    public static void main(String[] args) {
        Hub hub=new Hub("https://EXAMPLE.test:8443/");
        if(!hub.url.equals("https://example.test:8443/assist/")||!hub.permits(hub.url+"app.mjs"))throw new AssertionError();
        for(String u:new String[]{"http://example.test:8443/assist/","https://name@example.test:8443/",
                "https://example.test:0","https://example.test:65536","https://example.test:8443/assist/?k",
                "https://example.test:8443/assist/#secret","https://example.test:8443/assist/../other",
                "https://example.test:8443/assist/%2e%2e","file:///assist/","https://example.test:8443/web/"}) {
            boolean rejected=false;
            try {new Hub(u);}catch(IllegalArgumentException e){rejected=true;}
            if(!rejected||hub.permits(u))throw new AssertionError(u);
        }
        if(hub.permits("https://example.test.evil:8443/assist/")||hub.permits("https://example.test/assist/"))throw new AssertionError();
        System.out.println("PASS canonical HTTPS hub, origin, port and path rules");
    }
}
