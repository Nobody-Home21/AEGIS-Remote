package lab.aegis.assist;
import java.net.URI;
import java.util.Locale;
final class Hub {
    final String host, url;
    final int port;
    Hub(String value) {
        URI parsed = URI.create(value.trim());
        String server = parsed.getHost(), path = parsed.getRawPath();
        if (!"https".equalsIgnoreCase(parsed.getScheme()) || server == null ||
            !server.matches("[A-Za-z0-9][A-Za-z0-9.-]{0,252}") || server.endsWith(".") ||
            parsed.getRawAuthority().endsWith(":") || parsed.getRawUserInfo()!=null ||
            parsed.getRawFragment()!=null || parsed.getRawQuery()!=null ||
            !(path.isEmpty() || path.equals("/") || path.equals("/assist/") || path.equals("/assist")))
            throw new IllegalArgumentException("Use the exact private HTTPS address.");
        port = parsed.getPort()==-1 ? 443 : parsed.getPort();
        if (port<1 || port>65535) throw new IllegalArgumentException("Port out of range");
        host=server.toLowerCase(Locale.ROOT);
        url="https://"+host+(port==443?"":":"+port)+"/assist/";
    }
    boolean permits(String target){
        try {
            URI u=URI.create(target);
            return host.equalsIgnoreCase(u.getHost()) && "https".equalsIgnoreCase(u.getScheme()) &&
                port==(u.getPort()==-1?443:u.getPort()) && u.getRawUserInfo()==null &&
                u.getRawPath().startsWith("/assist/") && !u.getRawPath().contains("%") &&
                u.getRawQuery()==null && u.getRawFragment()==null && u.equals(u.normalize());
        }catch(IllegalArgumentException invalid){return false;}
    }
}
