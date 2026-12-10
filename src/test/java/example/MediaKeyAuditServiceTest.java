package example;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import com.sun.net.httpserver.HttpServer;

public final class MediaKeyAuditServiceTest {
    static class FakeClient extends MediaKeyAuditService.InfraiClient {
        final List<String> revoked = new ArrayList<>();
        String trace;
        int deletionChecks;
        boolean keepRevokedKey;
        boolean failSearch;
        FakeClient(boolean failSearch) {
            super(new MediaKeyAuditService.ServiceConfig("test", "http://localhost"));
            this.failSearch = failSearch;
        }
        @Override String request(String method, String path, String body) throws IOException {
            if (path.endsWith("/create")) return "{\"id\":\"temporary\"}";
            if (path.contains("/rotate/")) {
                require(body.contains("\"grace_hours\":4"), "nonzero grace window");
                return "{\"id\":\"replacement\"}";
            }
            if (path.equals("/logs/ingest")) {
                require(body.contains("temporary -> replacement"), "key identities in audit event");
                trace = body.split("\"trace_id\":\"")[1].split("\"")[0];
            }
            if (path.startsWith("/logs/search")) {
                require(path.contains("service=media-key-audit&trace_id=" + trace), "incident-filtered search");
                if (failSearch) throw new IOException("simulated search failure");
            }
            if (path.equals("/account/keys/list")) {
                deletionChecks++;
                if (keepRevokedKey) return "{\"data\":[{\"id\":\"replacement\"}]}";
            }
            if (method.equals("DELETE")) revoked.add(path.substring(path.lastIndexOf('/') + 1));
            return "{\"ok\":true,\"data\":[]}";
        }
    }
    static void require(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
    public static void main(String[] args) throws Exception {
        for (boolean fail : new boolean[]{false, true}) {
            FakeClient client = new FakeClient(fail);
            try {
                new MediaKeyAuditService(client).rotateLeakedMediaKey();
                require(!fail, "search failure must propagate");
            } catch (IOException expected) { require(fail, "unexpected failure"); }
            require(client.revoked.equals(List.of("replacement", "temporary")), "cleanup on success and failure");
            require(client.deletionChecks == 2, "verify both deletions");
        }
        FakeClient retained = new FakeClient(false);
        retained.keepRevokedKey = true;
        try {
            new MediaKeyAuditService(retained).rotateLeakedMediaKey();
            throw new AssertionError("retained key must fail verification");
        } catch (IOException expected) {
            require(expected.getMessage().equals("Key cleanup failed"), "deletion verification failure");
        }
        require(retained.revoked.equals(List.of("replacement", "temporary")), "continue cleanup after verification failure");
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        int[] requests = {0};
        server.createContext("/retry", exchange -> {
            int status = ++requests[0] == 1 ? 429 : 200;
            byte[] bytes = (status == 429 ? "{\"ok\": false}" : "{\"ok\":true}").getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Retry-After", "0");
            exchange.sendResponseHeaders(status, bytes.length);
            exchange.getResponseBody().write(bytes);
            exchange.close();
        });
        server.start();
        try {
            new MediaKeyAuditService.InfraiClient(new MediaKeyAuditService.ServiceConfig("test",
                "http://127.0.0.1:" + server.getAddress().getPort())).request("GET", "/retry", null);
            require(requests[0] == 2, "429 error envelope must retry");
        } finally { server.stop(0); }
        System.out.println("PASS: incident correlation, grace window, cleanup and 429 retry");
    }
}
