package chain.mi.node.core;

import java.util.Map;

/**
 * Exact Java port of resolveEffectiveMode() from index.js:
 * - pc -> full (unless explicitly configured light)
 * - mobile + auto -> full ONLY when charging AND on Wi-Fi/ethernet; otherwise light
 */
public final class HybridModePolicy {
    public static final String PROFILE_PC = "pc";
    public static final String PROFILE_MOBILE = "mobile";
    public static final String MODE_AUTO = "auto";
    public static final String MODE_LIGHT = "light";
    public static final String MODE_FULL = "full";

    public static final class Status {
        public final String profile;
        public final String configuredMode;
        public final String effectiveMode;
        public final boolean charging;
        public final String networkType;
        public final boolean miningAllowed;
        public final boolean relayAllowed;
        public final boolean fullStorageAllowed;
        public final String reason;

        Status(String profile, String configuredMode, String effectiveMode, boolean charging,
               String networkType, String reason) {
            this.profile = profile;
            this.configuredMode = configuredMode;
            this.effectiveMode = effectiveMode;
            this.charging = charging;
            this.networkType = networkType;
            this.miningAllowed = MODE_FULL.equals(effectiveMode);
            this.relayAllowed = MODE_FULL.equals(effectiveMode);
            this.fullStorageAllowed = MODE_FULL.equals(effectiveMode);
            this.reason = reason;
        }

        public Map<String, Object> toMap() {
            Map<String, Object> m = JsonCodec.obj();
            m.put("profile", profile);
            m.put("configuredMode", configuredMode);
            m.put("effectiveMode", effectiveMode);
            m.put("miningAllowed", miningAllowed);
            m.put("relayAllowed", relayAllowed);
            m.put("fullStorageAllowed", fullStorageAllowed);
            m.put("charging", charging);
            m.put("networkType", networkType);
            m.put("powerState", charging ? "charging" : "battery");
            m.put("networkState", isUnmetered(networkType) ? "unmetered" : networkType);
            m.put("reason", reason);
            return m;
        }
    }

    private HybridModePolicy() {}

    public static boolean isUnmetered(String networkType) {
        return "wifi".equals(networkType) || "ethernet".equals(networkType);
    }

    public static Status evaluate(String profileRaw, String configuredModeRaw, boolean charging, String networkTypeRaw) {
        String profile = PROFILE_PC.equalsIgnoreCase(profileRaw) ? PROFILE_PC : PROFILE_MOBILE;
        String configured = MODE_FULL.equalsIgnoreCase(configuredModeRaw) ? MODE_FULL
                : MODE_LIGHT.equalsIgnoreCase(configuredModeRaw) ? MODE_LIGHT : MODE_AUTO;
        String net = normalizeNetwork(networkTypeRaw);

        if (MODE_LIGHT.equals(configured)) {
            return new Status(profile, configured, MODE_LIGHT, charging, net, "configured_light");
        }
        if (MODE_FULL.equals(configured)) {
            return new Status(profile, configured, MODE_FULL, charging, net, "configured_full");
        }
        if (PROFILE_PC.equals(profile)) {
            return new Status(profile, configured, MODE_FULL, charging, net, "pc_default_full");
        }
        if (charging && isUnmetered(net)) {
            return new Status(profile, configured, MODE_FULL, true, net, "mobile_charging_wifi");
        }
        if (!charging && !isUnmetered(net)) {
            return new Status(profile, configured, MODE_LIGHT, false, net, "mobile_battery_and_metered");
        }
        if (!charging) {
            return new Status(profile, configured, MODE_LIGHT, false, net, "mobile_on_battery");
        }
        return new Status(profile, configured, MODE_LIGHT, true, net, "mobile_metered_network");
    }

    public static String normalizeNetwork(String raw) {
        if (raw == null) return "unknown";
        String n = raw.trim().toLowerCase();
        if ("wifi".equals(n) || "cellular".equals(n) || "ethernet".equals(n) || "offline".equals(n)) {
            return n;
        }
        return "unknown";
    }
}
