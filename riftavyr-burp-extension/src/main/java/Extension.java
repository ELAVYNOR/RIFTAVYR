import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;
import burp.api.montoya.sitemap.SiteMap;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.format.DateTimeFormatter;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.Executors;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.atomic.AtomicBoolean;

public class Extension implements BurpExtension {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final int MAX_BODY = 1_048_576;
    private static final int MAX_HISTORY = 100;
    private static final int MAX_RAW_MESSAGE = 1_500_000;
    private static final DateTimeFormatter TIME = DateTimeFormatter.ISO_OFFSET_DATE_TIME;

    private volatile HttpServer server;
    private volatile MontoyaApi api;
    private final AtomicBoolean running = new AtomicBoolean(false);

    @Override
    public void initialize(MontoyaApi montoyaApi) {
        this.api = montoyaApi;
        montoyaApi.extension().setName("RIFTAVYR Burp Extension");
        int port = parsePort(System.getenv("RIFTAVYR_BURP_BRIDGE_PORT"), 1338);
        try {
            startServer(port);
            montoyaApi.extension().registerUnloadingHandler(() -> stopServer());
            montoyaApi.logging().logToOutput("RIFTAVYR Burp Extension listening on 127.0.0.1:" + port);
        } catch (Exception e) {
            montoyaApi.logging().logToError("RIFTAVYR Burp Extension failed to start: " + e.getClass().getSimpleName() + ": " + e.getMessage());
        }
    }

    private static int parsePort(String value, int fallback) {
        try { int p = Integer.parseInt(value == null ? "" : value); return p >= 1024 && p <= 65535 ? p : fallback; }
        catch (NumberFormatException ignored) { return fallback; }
    }

    private void startServer(int port) throws IOException {
        HttpServer s = HttpServer.create(new InetSocketAddress("127.0.0.1", port), 32);
        s.createContext("/", this::handle);
        ThreadFactory tf = r -> { Thread t = new Thread(r, "riftavyr-burp-extension-http"); t.setDaemon(true); return t; };
        s.setExecutor(Executors.newFixedThreadPool(4, tf));
        s.start();
        server = s;
        running.set(true);
    }

    private void stopServer() {
        running.set(false);
        HttpServer s = server;
        if (s != null) { s.stop(1); server = null; }
    }

    private void handle(HttpExchange x) throws IOException {
        try {
            if (!"127.0.0.1".equals(x.getRemoteAddress().getAddress().getHostAddress()) && !"::1".equals(x.getRemoteAddress().getAddress().getHostAddress())) {
                send(x, 403, error("loopback clients only")); return;
            }
            String method = x.getRequestMethod();
            String path = x.getRequestURI().getPath();
            if ("GET".equals(method) && "/health".equals(path)) {
                ObjectNode out = JSON.createObjectNode(); out.put("ok", true); out.put("service", "riftavyr-burp-bridge"); out.put("version", "1.0.0"); send(x, 200, out); return;
            }
            if ("GET".equals(method) && "/history".equals(path)) { history(x); return; }
            if ("GET".equals(method) && path.startsWith("/history/")) { historyItem(x, path.substring(9)); return; }
            if ("GET".equals(method) && "/sitemap".equals(path)) { sitemap(x); return; }
            if ("GET".equals(method) && path.startsWith("/sitemap/")) { sitemapItem(x, path.substring(9)); return; }
            if ("POST".equals(method) && "/send".equals(path)) { replay(x); return; }
            send(x, 404, error("not found"));
        } catch (IllegalArgumentException e) { send(x, 400, error("invalid request")); }
        catch (Exception e) { api.logging().logToError("RIFTAVYR bridge request failed: " + e.getClass().getSimpleName()); send(x, 500, error("bridge operation failed")); }
        finally { x.close(); }
    }

    private void history(HttpExchange x) throws IOException {
        int limit = queryInt(x.getRequestURI().getRawQuery(), "limit", 50, 1, MAX_HISTORY);
        String q = queryValue(x.getRequestURI().getRawQuery(), "q");
        List<ProxyHttpRequestResponse> rows = api.proxy().history();
        ArrayNode out = JSON.createArrayNode();
        int start = Math.max(0, rows.size() - 5000);
        for (int i = rows.size() - 1; i >= start && out.size() < limit; i--) {
            ProxyHttpRequestResponse row = rows.get(i);
            String url;
            try { url = row.finalRequest().url(); } catch (Exception ignored) { continue; }
            if (!q.isBlank() && !url.toLowerCase(Locale.ROOT).contains(q.toLowerCase(Locale.ROOT))) continue;
            out.add(summary(row));
        }
        ObjectNode payload = JSON.createObjectNode(); payload.set("requests", out); send(x, 200, payload);
    }

    private void historyItem(HttpExchange x, String id) throws IOException {
        int wanted = parseId(id);
        for (ProxyHttpRequestResponse row : api.proxy().history()) {
            if (row.id() == wanted) { send(x, 200, detail(row)); return; }
        }
        send(x, 404, error("history item not found"));
    }

    private ObjectNode summary(ProxyHttpRequestResponse row) {
        ObjectNode n = JSON.createObjectNode();
        HttpRequest req = row.finalRequest();
        n.put("id", Integer.toString(row.id())); n.put("method", req.method()); n.put("url", req.url());
        n.put("status", row.hasResponse() ? (int) row.response().statusCode() : 0);
        n.put("length", row.hasResponse() ? row.response().toByteArray().length() : 0);
        n.put("time", row.time().format(TIME)); return n;
    }

    private ObjectNode detail(ProxyHttpRequestResponse row) {
        ObjectNode n = summary(row);
        byte[] request = row.finalRequest().toByteArray().getBytes();
        n.put("request_raw_b64", Base64.getEncoder().encodeToString(request));
        if (row.hasResponse()) n.put("response_raw_b64", Base64.getEncoder().encodeToString(row.response().toByteArray().getBytes()));
        else n.putNull("response_raw_b64");
        return n;
    }

    private void sitemap(HttpExchange x) throws IOException {
        String prefix = queryValue(x.getRequestURI().getRawQuery(), "prefix");
        ArrayNode entries = JSON.createArrayNode();
        List<HttpRequestResponse> rows = api.siteMap().requestResponses();
        int count = 0;
        for (int i = rows.size() - 1; i >= 0 && count < 10000; i--) {
            HttpRequestResponse row = rows.get(i);
            String url = row.request().url();
            if (!prefix.isBlank() && !url.startsWith(prefix)) continue;
            ObjectNode n = JSON.createObjectNode(); n.put("id", Integer.toString(i + 1)); n.put("url", url); n.put("method", row.request().method());
            n.put("status", row.hasResponse() ? (int) row.response().statusCode() : 0); entries.add(n); count++;
        }
        ObjectNode payload = JSON.createObjectNode(); payload.set("entries", entries); send(x, 200, payload);
    }

    private void sitemapItem(HttpExchange x, String id) throws IOException {
        int wanted = parseId(id); List<HttpRequestResponse> rows = api.siteMap().requestResponses();
        if (wanted < 1 || wanted > rows.size()) { send(x, 404, error("sitemap entry not found")); return; }
        HttpRequestResponse row = rows.get(wanted - 1); ObjectNode n = JSON.createObjectNode();
        n.put("id", id); n.put("url", row.request().url()); n.put("method", row.request().method());
        n.put("request_raw_b64", Base64.getEncoder().encodeToString(row.request().toByteArray().getBytes()));
        if (row.hasResponse()) n.put("response_raw_b64", Base64.getEncoder().encodeToString(row.response().toByteArray().getBytes()));
        else n.putNull("response_raw_b64"); send(x, 200, n);
    }

    private void replay(HttpExchange x) throws IOException {
        byte[] body = x.getRequestBody().readNBytes(MAX_BODY + 1);
        if (body.length > MAX_BODY) { send(x, 413, error("request too large")); return; }
        JsonNode input = JSON.readTree(body);
        String host = requiredText(input, "host", 253);
        int port = input.path("port").asInt(-1); boolean tls = input.path("tls").asBoolean(false);
        String rawB64 = requiredText(input, "raw_b64", MAX_RAW_MESSAGE * 2);
        if (port < 1 || port > 65535) throw new IllegalArgumentException();
        byte[] raw = Base64.getDecoder().decode(rawB64);
        if (raw.length == 0 || raw.length > MAX_RAW_MESSAGE) throw new IllegalArgumentException();
        String scheme = tls ? "https" : "http";
        String path = extractRequestPath(new String(raw, StandardCharsets.ISO_8859_1));
        String url = scheme + "://" + host + ":" + port + path;
        HttpService service = HttpService.httpService(host, port, tls);
        HttpRequest request = HttpRequest.httpRequest(service, ByteArray.byteArray(raw));
        if (!api.scope().isInScope(url) || !request.isInScope()) { send(x, 403, error("replay target is outside Burp scope")); return; }
        HttpRequestResponse result = api.http().sendRequest(request);
        ObjectNode out = JSON.createObjectNode();
        out.put("status", result.hasResponse() ? (int) result.response().statusCode() : 0);
        if (result.hasResponse()) out.put("response_raw_b64", Base64.getEncoder().encodeToString(result.response().toByteArray().getBytes()));
        else out.putNull("response_raw_b64"); send(x, 200, out);
    }

    private static String extractRequestPath(String raw) {
        String first = raw.split("\\r?\\n", 2)[0]; String[] parts = first.split(" ", 3);
        if (parts.length < 2 || !parts[1].startsWith("/") || parts[1].startsWith("//")) throw new IllegalArgumentException();
        return parts[1];
    }
    private static int parseId(String id) { try { int n = Integer.parseInt(id); if (n < 1) throw new IllegalArgumentException(); return n; } catch (NumberFormatException e) { throw new IllegalArgumentException(); } }
    private static String requiredText(JsonNode n, String key, int max) { JsonNode v = n == null ? null : n.get(key); if (v == null || !v.isTextual() || v.asText().isBlank() || v.asText().length() > max) throw new IllegalArgumentException(); return v.asText(); }
    private static int queryInt(String query, String key, int fallback, int min, int max) { try { int n = Integer.parseInt(queryValue(query, key)); return Math.max(min, Math.min(max, n)); } catch (Exception e) { return fallback; } }
    private static String queryValue(String query, String key) { if (query == null) return ""; for (String pair : query.split("&")) { String[] kv = pair.split("=", 2); if (kv.length == 2 && kv[0].equals(key)) return java.net.URLDecoder.decode(kv[1], StandardCharsets.UTF_8).substring(0, Math.min(2048, java.net.URLDecoder.decode(kv[1], StandardCharsets.UTF_8).length())); } return ""; }
    private static ObjectNode error(String message) { ObjectNode n = JSON.createObjectNode(); n.put("error", message); return n; }
    private static void send(HttpExchange x, int status, JsonNode payload) throws IOException { byte[] bytes = JSON.writeValueAsBytes(payload); x.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8"); x.getResponseHeaders().set("Cache-Control", "no-store"); x.getResponseHeaders().set("X-Content-Type-Options", "nosniff"); x.sendResponseHeaders(status, bytes.length); x.getResponseBody().write(bytes); }
}
