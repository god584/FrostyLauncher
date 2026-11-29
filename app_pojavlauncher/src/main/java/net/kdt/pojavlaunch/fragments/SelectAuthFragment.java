package net.kdt.pojavlaunch.fragments;

import android.app.AlertDialog;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.InputType;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.EditText;
import android.widget.Toast;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.fragment.app.Fragment;

import net.kdt.pojavlaunch.R;
import net.kdt.pojavlaunch.Tools;
import net.kdt.pojavlaunch.value.MinecraftAccount;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class SelectAuthFragment extends Fragment {
    public static final String TAG = "SelectAuthFragment";

    private static final ExecutorService AUTH_EXECUTOR = Executors.newCachedThreadPool();
    private static final Handler MAIN_HANDLER = new Handler(Looper.getMainLooper());

    public interface LoginCallback {
        void onSuccess(MinecraftAccount account);
        void onError(String message);
    }

    @Nullable
    @Override
    public View onCreateView(@NonNull LayoutInflater inflater, @Nullable ViewGroup container, @Nullable Bundle savedInstanceState) {
        return inflater.inflate(R.layout.fragment_select_auth, container, false);
    }

    @Override
    public void onViewCreated(@NonNull View view, @Nullable Bundle savedInstanceState) {
        super.onViewCreated(view, savedInstanceState);

        View microsoftBtn = view.findViewById(R.id.button_microsoft_authentication);
        View cookieBtn = view.findViewById(R.id.button_cookie_login);

        if (microsoftBtn != null) {
            microsoftBtn.setOnClickListener(v -> openMicrosoftLogin());
        }

        if (cookieBtn != null) {
            cookieBtn.setOnClickListener(v -> showCookieLoginDialog());
        }
    }

    private void openMicrosoftLogin() {
        try {
            getParentFragmentManager()
                    .beginTransaction()
                    .setReorderingAllowed(true)
                    .addToBackStack(MicrosoftLoginFragment.TAG)
                    .replace(R.id.container_fragment, MicrosoftLoginFragment.class, null, MicrosoftLoginFragment.TAG)
                    .commit();
        } catch (Exception e) {
            Toast.makeText(requireContext(), e.getMessage(), Toast.LENGTH_SHORT).show();
        }
    }

    private void showCookieLoginDialog() {
        if (!isAdded()) return;

        EditText input = new EditText(requireContext());
        input.setHint("Paste Netscape .txt cookies here");
        input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE);
        input.setMinLines(6);
        input.setMaxLines(12);

        new AlertDialog.Builder(requireContext())
                .setTitle("Cookie login")
                .setView(input)
                .setPositiveButton("Login", (dialog, which) -> {
                    String raw = input.getText() != null ? input.getText().toString() : "";
                    Toast.makeText(requireContext(), "Authenticating...", Toast.LENGTH_SHORT).show();
                    CookieAuthHelper.login(raw, new LoginCallback() {
                        @Override
                        public void onSuccess(MinecraftAccount account) {
                            if (!isAdded()) return;
                            Toast.makeText(requireContext(), "Logged in: " + account.username, Toast.LENGTH_SHORT).show();
                            getParentFragmentManager().popBackStack();
                        }

                        @Override
                        public void onError(String message) {
                            if (!isAdded()) return;
                            Toast.makeText(requireContext(), "Login failed: " + message, Toast.LENGTH_LONG).show();
                        }
                    });
                })
                .setNegativeButton("Cancel", null)
                .show();
    }
    private static class CookieAuthHelper {

        private static class CookieEntry {
            final String domain;
            final boolean includeSubdomains;
            final String path;
            final boolean secure;
            final long expiry;
            final String name;
            final String value;

            CookieEntry(String domain, boolean includeSubdomains, String path, boolean secure, long expiry, String name, String value) {
                this.domain = domain;
                this.includeSubdomains = includeSubdomains;
                this.path = path;
                this.secure = secure;
                this.expiry = expiry;
                this.name = name;
                this.value = value;
            }
        }

        static void login(String rawNetscape, LoginCallback callback) {
            AUTH_EXECUTOR.execute(() -> authenticateWithCookie(rawNetscape, callback));
        }

        private static void authenticateWithCookie(String rawNetscape, LoginCallback callback) {
            try {
                List<CookieEntry> jar = parseCookies(rawNetscape);
                if (jar.isEmpty()) {
                    postError(callback, "Invalid cookie format");
                    return;
                }

                String mcAccessToken = extractMcTokenFromCookies(jar);
                if (mcAccessToken == null || mcAccessToken.isEmpty()) {
                    String authUrl = "https://login.live.com/oauth20_authorize.srf"
                            + "?client_id=00000000402b5328"
                            + "&redirect_uri=https://login.live.com/oauth20_desktop.srf"
                            + "&response_type=token"
                            + "&scope=service::user.auth.xboxlive.com::MBI_SSL";

                    String msaToken = resolveMsaToken(authUrl, jar);
                    if (msaToken == null || msaToken.isEmpty()) {
                        postError(callback, "Could not obtain MSA access_token from cookies");
                        return;
                    }

                    JSONObject xblPayload = new JSONObject();
                    JSONObject xblProps = new JSONObject();
                    xblProps.put("AuthMethod", "RPS");
                    xblProps.put("SiteName", "user.auth.xboxlive.com");
                    xblProps.put("RpsTicket", "d=" + msaToken);
                    xblPayload.put("Properties", xblProps);
                    xblPayload.put("RelyingParty", "http://auth.xboxlive.com");
                    xblPayload.put("TokenType", "JWT");

                    String xblResp = httpPostJson("https://user.auth.xboxlive.com/user/authenticate", xblPayload.toString());
                    JSONObject xblJson = new JSONObject(xblResp);
                    String xblToken = xblJson.getString("Token");
                    String uhs = xblJson.getJSONObject("DisplayClaims").getJSONArray("xui").getJSONObject(0).getString("uhs");

                    JSONObject xstsPayload = new JSONObject();
                    JSONObject xstsProps = new JSONObject();
                    xstsProps.put("SandboxId", "RETAIL");
                    xstsProps.put("UserTokens", new JSONArray().put(xblToken));
                    xstsPayload.put("Properties", xstsProps);
                    xstsPayload.put("RelyingParty", "rp://api.minecraftservices.com/");
                    xstsPayload.put("TokenType", "JWT");

                    String xstsResp = httpPostJson("https://xsts.auth.xboxlive.com/xsts/authorize", xstsPayload.toString());
                    JSONObject xstsJson = new JSONObject(xstsResp);
                    String xstsToken = xstsJson.getString("Token");

                    JSONObject mcAuthPayload = new JSONObject();
                    mcAuthPayload.put("identityToken", "XBL3.0 x=" + uhs + ";" + xstsToken);

                    String mcAuthResp = httpPostJson("https://api.minecraftservices.com/authentication/login_with_xbox", mcAuthPayload.toString());
                    JSONObject mcAuthJson = new JSONObject(mcAuthResp);
                    mcAccessToken = mcAuthJson.getString("access_token");
                }

                String profileResp = httpGetWithBearer("https://api.minecraftservices.com/minecraft/profile", mcAccessToken);
                JSONObject profileJson = new JSONObject(profileResp);
                if (!profileJson.has("name") || !profileJson.has("id")) {
                    postError(callback, "Account does not own Minecraft Java");
                    return;
                }

                String username = profileJson.getString("name");
                String uuid = profileJson.getString("id");

                MinecraftAccount account = new MinecraftAccount();
                account.username = username;
                account.profileId = uuid;
                account.accessToken = mcAccessToken;
                account.isMicrosoft = true;
                saveAccountJson(account);

                MAIN_HANDLER.post(() -> callback.onSuccess(account));
            } catch (Exception e) {
                postError(callback, e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName());
            }
        }

        private static String extractMcTokenFromCookies(List<CookieEntry> jar) {
            for (CookieEntry c : jar) {
                if ("bearer_token".equals(c.name) && !c.value.isEmpty()) {
                    return c.value.trim();
                }
            }
            for (CookieEntry c : jar) {
                if ("access_token".equals(c.name) && !c.value.isEmpty()) {
                    try {
                        String decoded = URLDecoder.decode(c.value, "UTF-8");
                        JSONObject obj = new JSONObject(decoded);
                        String tok = obj.optString("accessToken", "");
                        if (!tok.isEmpty()) return tok;
                    } catch (Exception ignored) {
                    }
                }
            }
            return null;
        }

        private static List<CookieEntry> parseCookies(String raw) {
            List<CookieEntry> list = new ArrayList<>();
            if (raw == null) return list;

            String[] lines = raw.split("\\r?\\n");
            for (String line : lines) {
                String trimmed = line.trim();
                if (trimmed.isEmpty() || trimmed.startsWith("#")) continue;

                String[] cols = line.split("\\t", -1);
                if (cols.length < 7) continue;

                String domain = cols[0].trim();
                boolean sub = "TRUE".equalsIgnoreCase(cols[1].trim());
                String path = cols[2].trim();
                boolean secure = "TRUE".equalsIgnoreCase(cols[3].trim());
                long exp = 0;
                try {
                    exp = Long.parseLong(cols[4].trim());
                } catch (Exception ignored) {
                }
                String name = cols[5].trim();
                String value = cols[6];
                if (!name.isEmpty()) {
                    list.add(new CookieEntry(domain, sub, path, secure, exp, name, value));
                }
            }
            return list;
        }

        private static String resolveMsaToken(String startUrl, List<CookieEntry> jar) throws Exception {
            String currentUrl = startUrl;
            for (int hop = 0; hop < 8; hop++) {
                HttpURLConnection conn = (HttpURLConnection) new URL(currentUrl).openConnection();
                conn.setInstanceFollowRedirects(false);
                conn.setRequestMethod("GET");
                conn.setRequestProperty("User-Agent", "Mozilla/5.0");

                String cookieHeader = buildCookieHeader(currentUrl, jar);
                if (!cookieHeader.isEmpty()) {
                    conn.setRequestProperty("Cookie", cookieHeader);
                }

                int code = conn.getResponseCode();
                String location = conn.getHeaderField("Location");
                String body = readStream(code >= 400 ? conn.getErrorStream() : conn.getInputStream());
                conn.disconnect();

                String token = extractAccessToken(currentUrl + "#" + (location != null ? location : "") + "#" + body);
                if (token != null && !token.isEmpty()) {
                    return token;
                }

                if (location != null && !location.isEmpty()) {
                    currentUrl = new URL(new URL(currentUrl), location).toString();
                } else {
                    break;
                }
            }
            return null;
        }

        private static String extractAccessToken(String text) {
            if (text == null) return null;
            int idx = text.indexOf("access_token=");
            if (idx == -1) return null;
            String sub = text.substring(idx + "access_token=".length());
            int end = sub.indexOf('&');
            if (end == -1) end = sub.indexOf('#');
            if (end == -1) end = sub.indexOf('"');
            if (end == -1) end = sub.indexOf('\'');
            return end != -1 ? sub.substring(0, end) : sub;
        }

        private static String buildCookieHeader(String urlStr, List<CookieEntry> jar) {
            try {
                String host = new URL(urlStr).getHost().toLowerCase();
                StringBuilder sb = new StringBuilder();
                for (CookieEntry c : jar) {
                    String dom = c.domain.startsWith(".") ? c.domain.substring(1).toLowerCase() : c.domain.toLowerCase();
                    if (host.equals(dom) || (c.includeSubdomains && host.endsWith("." + dom))) {
                        if (sb.length() > 0) sb.append("; ");
                        sb.append(c.name).append("=").append(c.value);
                    }
                }
                return sb.toString();
            } catch (Exception e) {
                return "";
            }
        }

        private static String httpPostJson(String urlStr, String jsonBody) throws Exception {
            HttpURLConnection conn = (HttpURLConnection) new URL(urlStr).openConnection();
            conn.setRequestMethod("POST");
            conn.setDoOutput(true);
            conn.setRequestProperty("Content-Type", "application/json");
            conn.setRequestProperty("Accept", "application/json");

            try (OutputStream os = conn.getOutputStream()) {
                os.write(jsonBody.getBytes(StandardCharsets.UTF_8));
            }

            int code = conn.getResponseCode();
            String resp = readStream(code >= 400 ? conn.getErrorStream() : conn.getInputStream());
            conn.disconnect();
            if (code < 200 || code >= 300) {
                throw new RuntimeException("HTTP " + code + ": " + resp);
            }
            return resp;
        }

        private static String httpGetWithBearer(String urlStr, String bearerToken) throws Exception {
            HttpURLConnection conn = (HttpURLConnection) new URL(urlStr).openConnection();
            conn.setRequestMethod("GET");
            conn.setRequestProperty("Authorization", "Bearer " + bearerToken);
            conn.setRequestProperty("Accept", "application/json");

            int code = conn.getResponseCode();
            String resp = readStream(code >= 400 ? conn.getErrorStream() : conn.getInputStream());
            conn.disconnect();
            if (code < 200 || code >= 300) {
                throw new RuntimeException("Profile HTTP " + code);
            }
            return resp;
        }

        private static String readStream(InputStream is) {
            if (is == null) return "";
            StringBuilder sb = new StringBuilder();
            try (BufferedReader br = new BufferedReader(new InputStreamReader(is, StandardCharsets.UTF_8))) {
                String line;
                while ((line = br.readLine()) != null) {
                    sb.append(line);
                }
            } catch (Exception ignored) {
            }
            return sb.toString();
        }

        private static void saveAccountJson(MinecraftAccount account) throws Exception {
            File dir = new File(Tools.DIR_DATA, "accounts");
            if (!dir.exists() && !dir.mkdirs()) {
                throw new RuntimeException("Failed to create accounts directory");
            }
            File out = new File(dir, account.profileId + ".json");
            JSONObject json = new JSONObject();
            json.put("username", account.username);
            json.put("profileId", account.profileId);
            json.put("accessToken", account.accessToken);
            json.put("isMicrosoft", true);

            try (FileOutputStream fos = new FileOutputStream(out)) {
                fos.write(json.toString(2).getBytes(StandardCharsets.UTF_8));
            }
        }

        private static void postError(LoginCallback callback, String msg) {
            MAIN_HANDLER.post(() -> callback.onError(msg));
        }
    }
                }
