package link.bewith.nexus;

import java.net.URI;
import java.net.URISyntaxException;

/** Untrusted launch links may only reach offline verification, never an action. */
final class NetworkInviteLink {
    private static final String QUERY = "invite=";

    private NetworkInviteLink() { }

    static String parse(String text) {
        if (text == null || text.length() > 2068) return null;
        try {
            URI uri = new URI(text);
            String path = uri.getRawPath();
            if (!"nexus".equals(uri.getScheme()) || !"join".equals(uri.getRawAuthority())
                    || !(path == null || path.isEmpty() || "/".equals(path)) || uri.getRawFragment() != null) {
                return null;
            }
            String query = uri.getRawQuery();
            if (query == null || !query.startsWith(QUERY)) return null;
            String invite = query.substring(QUERY.length());
            return invite.length() <= 2048 && invite.matches("nxi1-[A-Za-z0-9]+") ? invite : null;
        } catch (URISyntaxException malformed) {
            return null;
        }
    }
}
