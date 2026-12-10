package example;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.UUID;

public final class MediaKeyAuditService {
    private static final String ROTATION_CAPABILITY = "account.keys.rotate";
    public record ServiceConfig(String apiKey, String baseUrl) {
        public static ServiceConfig fromEnvironment() {
            String key = System.getenv("INFRAI_API_KEY");
            if (key == null || key.isBlank()) throw new IllegalStateException("INFRAI_API_KEY is required");
            String base = System.getenv().getOrDefault("INFRAI_BASE_URL", "https://api.infrai.cc/v1");
            return new ServiceConfig(key, base);
        }
    }

    public record IncidentReport(String temporaryKeyId, String replacementKeyId, String logSearchResponse) {
        public IncidentReport(String logSearchResponse) {
            this("unknown", "unknown", logSearchResponse);
        }
    }

    static class InfraiClient {
        private final ServiceConfig config;
        private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(15)).build();

        InfraiClient(ServiceConfig config) { this.config = config; }

        String request(String method, String path, String body) throws IOException, InterruptedException {
            int attempt = 0;
            while (true) {
                HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(config.baseUrl() + path))
                    .timeout(Duration.ofSeconds(30))
                    .header("Authorization", "Bearer " + config.apiKey())
                    .header("Content-Type", "application/json")
                    .method(method, HttpRequest.BodyPublishers.ofString(body == null ? "" : body));
                HttpResponse<String> response = http.send(builder.build(), HttpResponse.BodyHandlers.ofString());
                String envelope = response.body();
                if (response.statusCode() == 429 && attempt < 4) {
                    long wait = retryAfter(response, attempt);
                    Thread.sleep(wait);
                    attempt++;
                    continue;
                }
                if (response.statusCode() >= 400 || envelope.matches("(?s).*\"ok\"\\s*:\\s*false.*")) throw new IOException("Infrai request rejected (HTTP " + response.statusCode() + "): " + envelope);
                return envelope;
            }
        }

        private long retryAfter(HttpResponse<String> response, int attempt) {
            return response.headers().firstValue("Retry-After").map(v -> {
                try { return Long.parseLong(v) * 1000L; } catch (NumberFormatException ignored) { return 1000L << attempt; }
            }).orElse(1000L << attempt);
        }
    }

    private final InfraiClient client;
    public MediaKeyAuditService(InfraiClient client) { this.client = client; }

    public IncidentReport rotateLeakedMediaKey() throws IOException, InterruptedException {
        String incident = UUID.randomUUID().toString();
        String temporaryId = null;
        String replacementId = null;
        Exception failure = null;
        try {
            String create = client.request("POST", "/account/keys/create", "{\"name\":\"classroom-temporary-" + incident + "\",\"scopes\":[\"media\"],\"idempotency_key\":\"" + UUID.randomUUID() + "\"}");
            temporaryId = extract(create, "id");
            client.request("POST", "/account/keys/suspected_compromise/" + temporaryId,
                "{\"confirmed_leak\":true,\"auto_rotate\":false,\"idempotency_key\":\"" + UUID.randomUUID() + "\"}");
            String rotated = client.request("POST", "/account/keys/rotate/" + temporaryId,
                "{\"grace_hours\":4,\"idempotency_key\":\"" + UUID.randomUUID() + "\"}");
            replacementId = extract(rotated, "id");
            client.request("POST", "/logs/ingest", "{\"entries\":[{\"message\":\"Classroom media key rotated after confirmed leak: "
                + temporaryId + " -> " + replacementId + "\",\"level\":\"info\",\"service\":\"media-key-audit\",\"trace_id\":\""
                + incident + "\"}],\"idempotency_key\":\"" + UUID.randomUUID() + "\"}");
            String search = client.request("GET", "/logs/search?service=media-key-audit&trace_id=" + incident, null);
            return new IncidentReport(temporaryId, replacementId, search);
        } catch (IOException | InterruptedException | RuntimeException e) {
            failure = e;
            throw e;
        } finally {
            IOException cleanupFailure = null;
            for (String id : new String[]{replacementId, temporaryId}) {
                if (id == null) continue;
                try {
                    client.request("DELETE", "/account/keys/revoke/" + id, null);
                    String remaining = client.request("GET", "/account/keys/list", null);
                    if (java.util.regex.Pattern.compile("\"id\"\\s*:\\s*\"" + java.util.regex.Pattern.quote(id) + "\"")
                            .matcher(remaining).find()) {
                        throw new IOException("Key still listed after revocation: " + id);
                    }
                } catch (IOException | InterruptedException e) {
                    if (cleanupFailure == null) cleanupFailure = new IOException("Key cleanup failed", e);
                    else cleanupFailure.addSuppressed(e);
                }
            }
            if (cleanupFailure != null) {
                if (failure != null) failure.addSuppressed(cleanupFailure);
                else throw cleanupFailure;
            }
        }
    }

    private static String extract(String json, String field) {
        String marker = "\"" + field + "\":";
        int start = json.indexOf(marker);
        if (start < 0) return "unknown";
        start += marker.length();
        while (start < json.length() && (json.charAt(start) == ' ' || json.charAt(start) == '"')) start++;
        int end = start;
        while (end < json.length() && json.charAt(end) != '"' && json.charAt(end) != ',' && json.charAt(end) != '}') end++;
        return json.substring(start, end);
    }

    public static void main(String[] args) throws Exception {
        ServiceConfig config = ServiceConfig.fromEnvironment();
        MediaKeyAuditService service = new MediaKeyAuditService(new InfraiClient(config));
        System.out.println(service.rotateLeakedMediaKey());
    }
}
