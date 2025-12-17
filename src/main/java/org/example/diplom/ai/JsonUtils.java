package org.example.diplom.ai;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.experimental.UtilityClass;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

@UtilityClass
public class JsonUtils {

    private static final ObjectMapper OM = new ObjectMapper();

    public static String tryExtractOllamaResponseField(String body) {
        try {
            JsonNode root = OM.readTree(body);
            if (root.has("response")) {
                JsonNode r = root.get("response");
                if (r.isTextual()) return r.asText();
            }
        } catch (Exception ignored) { }
        return null;
    }

    private static final Pattern FIRST_OBJECT = Pattern.compile("\\{(?s).*\\}");

    public static String extractJsonObject(String text) {
        if (text == null) return null;

        String cleaned = text
                .replace("```json", "```")
                .replace("```JSON", "```")
                .replace("```", "\n")
                .replaceAll("(?i)^(sure,?\\s+)?here( is|\\'s)?\\s+(the|a)?\\s*json:?\\s*", "")
                .trim();

        Matcher m = FIRST_OBJECT.matcher(cleaned);
        if (!m.find()) return null;

        String candidate = m.group();
        int lastBrace = candidate.lastIndexOf('}');
        if (lastBrace > 0) {
            candidate = candidate.substring(0, lastBrace + 1);
        }
        return candidate.trim();
    }

    public static String finalClean(String s) {
        if (s == null) return null;
        return s
                .replace("```json", "")
                .replace("```", "")
                .replace("\uFEFF", "") // BOM
                .trim();
    }
}
