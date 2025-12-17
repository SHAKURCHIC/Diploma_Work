package org.example.diplom.ai;

import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.example.diplom.ai.dto.SecRequestDto;
import org.example.diplom.ai.dto.SecResponseDto;
import org.example.diplom.util.PromptBuilder;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Service;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.reactive.function.client.WebClientRequestException;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

@Slf4j
@Service
@RequiredArgsConstructor
public class AiService {

    @Value("${ai.ollama.chunkTimeout.seconds:${ai.chunkTimeout.seconds:240}}")
    private long chunkTimeoutSeconds;

    @Value("${ai.ollama.timeout.seconds:${ai.timeout.seconds:${ai.timeoutSec:240}}}")
    private long aiTimeoutSeconds;

    private final ObjectMapper om;

    @Qualifier("ollamaWebClient")
    private final WebClient ollamaClient;

    @Value("${ollama.model.primary:${ai.modelPrimary:qwen2.5:1.5b-instruct}}")
    private String primaryModel;

    @Value("${ollama.model.fallbacks:${ai.modelFallbacks:llama3.2:3b,gemma2:2b,qwen2.5:3b}}")
    private String[] fallbacks;

    private static final String SYSTEM_PROMPT = """
You are a strict JSON emitter.
OUTPUT RULES:
- Output ONLY a single raw JSON object valid for Jackson (UTF-8, no BOM).
- No prose, no markdown, no comments.
- Double-quoted keys/strings, no trailing commas.
- If you cannot produce JSON, output {}.
- Return realistic but as detailed as possible security findings.
""";

    private static final String SCHEMA_SNIPPET = """
SCHEMA (single object):
{
  "summary": "string (1 short paragraph, English)",
  "issues": [
    {
      "severity": "HIGH|MEDIUM|LOW",
      "location": "HEAD|BODY|SCRIPTS|STYLES|URL",
      "description": "string (1–2 sentences, English)",
      "recommendation": "string (1–2 sentences, English)",
      "owasp_top10": "Axx:2021-Name",
      "codeExample": "short vulnerable snippet (<=12 lines)",
      "fixedExample": "short fixed snippet (<=12 lines)"
    }
  ]
}
Return UP TO 20 issues.
If the page contains non-trivial content, you should normally report SEVERAL
issues (for example 8–15) across different locations when possible.
Treat missing hardening, weak patterns and bad practices as separate issues,
not only obviously exploitable bugs.
Only return 0 issues when there are truly no meaningful concerns.
""";

    public SecResponseDto analyze(SecRequestDto req) {
        String userPrompt = buildPrompt(req);
        String[] models = buildModelOrder();
        Exception lastErr = null;
        long timeoutSec = effectiveTimeoutSeconds(req);

        for (String model : models) {
            try {
                String raw = callModel(model, userPrompt, timeoutSec);
                SecResponseDto dto = decodeToDto(raw);
                int cnt = (dto.getIssues() == null) ? 0 : dto.getIssues().size();
                log.info("AI ok (monolithic), issues={}", cnt);
                return dto;
            } catch (Exception e) {
                lastErr = e;
                log.warn("Model {} failed: {}", model, e.toString());
                try {
                    TimeUnit.MILLISECONDS.sleep(150);
                } catch (InterruptedException ignore) {
                }
            }
        }

        log.warn("All models failed, returning empty report. Last error: {}",
                lastErr == null ? "n/a" : lastErr.toString());
        SecResponseDto empty = new SecResponseDto();
        empty.setSummary("Не удалось получить корректный ответ модели.");
        return empty;
    }

    public SecResponseDto secAnalyze(SecRequestDto req) {
        try {
            return QuickHeuristics.from(req);
        } catch (Exception e) {
            log.warn("Quick heuristics failed", e);
            SecResponseDto fallback = new SecResponseDto();
            fallback.setSummary("Анализ не выполнен из-за ошибки. Попробуйте ещё раз.");
            return fallback;
        }
    }

    public SecResponseDto analyzeChunked(SecRequestDto req) {
        List<SecResponseDto.Issue> all = new ArrayList<>();
        long perChunkTimeoutSec = chunkTimeoutSeconds;

        String headTrimmed = trim(nz(req.getHead()), 9_000);
        String bodyTrimmed = trim(nz(req.getBody()), 10_000);
        String scriptsTrimmed = trim(nz(req.getScripts()), 8_000);
        String stylesTrimmed = trim(nz(req.getStyles()), 5_000);

        all.addAll(callOne(
                "URL",
                PromptBuilder.buildUrlPrompt(req.getUrl(), 3),
                perChunkTimeoutSec
        ));

        all.addAll(callOne(
                "HEAD",
                PromptBuilder.buildStrictPrompt(req.getUrl(), "HEAD", headTrimmed, 4),
                perChunkTimeoutSec
        ));

        all.addAll(callOne(
                "BODY",
                PromptBuilder.buildStrictPrompt(req.getUrl(), "BODY", bodyTrimmed, 4),
                perChunkTimeoutSec
        ));

        all.addAll(callOne(
                "SCRIPTS",
                PromptBuilder.buildStrictPrompt(req.getUrl(), "SCRIPTS", scriptsTrimmed, 4),
                perChunkTimeoutSec
        ));

        all.addAll(callOne(
                "STYLES",
                PromptBuilder.buildStrictPrompt(req.getUrl(), "STYLES", stylesTrimmed, 3),
                perChunkTimeoutSec
        ));

        List<SecResponseDto.Issue> merged = new ArrayList<>(all);

        SecResponseDto dto = new SecResponseDto();
        dto.setSummary("Сводный анализ по блокам (chunked).");

        int maxIssues = 20;
        if (merged.size() > maxIssues) {
            merged = merged.subList(0, maxIssues);
        }
        dto.setIssues(merged);
        return dto;
    }

    private List<SecResponseDto.Issue> callOne(String tag, String prompt, long timeoutSec) {
        String raw = null;
        try {
            raw = callModel(primaryModel, prompt, timeoutSec);
            SecResponseDto part = decodeToDto(raw);

            if (part == null || part.getIssues() == null || part.getIssues().isEmpty()) {
                String cut = raw.substring(0, Math.min(raw.length(), 600))
                        .replace("\r", "\\r")
                        .replace("\n", "\\n");
                log.info("Chunk {} returned 0 issues, rawSnippet={}", tag, cut);
                return List.of();
            }

            log.info("Chunk {} ok, issues={}", tag, part.getIssues().size());
            return part.getIssues();
        } catch (Exception e) {
            String snippet;
            if (raw == null) {
                snippet = "null";
            } else {
                String cut = raw.substring(0, Math.min(raw.length(), 600));
                snippet = cut.replace("\r", "\\r").replace("\n", "\\n");
            }
            log.warn("Chunk {} failed: {} | rawSnippet={}", tag, e.toString(), snippet);
            return List.of();
        }
    }

    private String[] buildModelOrder() {
        if (fallbacks == null || fallbacks.length == 0) {
            return new String[]{primaryModel};
        }
        String[] arr = new String[1 + fallbacks.length];
        arr[0] = primaryModel;
        System.arraycopy(fallbacks, 0, arr, 1, fallbacks.length);
        return arr;
    }

    private long effectiveTimeoutSeconds(SecRequestDto req) {
        int len = 0;
        if (req.getHead() != null) len += req.getHead().length();
        if (req.getBody() != null) len += req.getBody().length();
        if (req.getScripts() != null) len += req.getScripts().length();
        if (req.getStyles() != null) len += req.getStyles().length();

        long extra = (len / 30_000) * 15L;

        long base = Math.max(aiTimeoutSeconds, aiTimeoutSeconds + extra);
        long max = 500L;
        return Math.min(max, base);
    }

    private String buildPrompt(SecRequestDto req) {
        String head = nz(req.getHead());
        String body = nz(req.getBody());
        String scripts = nz(req.getScripts());
        String styles = nz(req.getStyles());

        String concat = """
=== URL ===
%s

=== HEAD (may be trimmed) ===
%s

=== BODY (may be trimmed) ===
%s

=== SCRIPTS (may be trimmed) ===
%s

=== STYLES (may be trimmed) ===
%s
""".formatted(nz(req.getUrl()), head, body, scripts, styles);

        if (concat.length() > 140_000) {
            concat = concat.substring(0, 140_000);
        }

        return SCHEMA_SNIPPET + """
Analyze the provided fragments. Check EACH block: HEAD, BODY, SCRIPTS, STYLES,
and also consider URL-level issues.
Treat every independent weakness, missing hardening or bad practice as a separate issue.
Report ONLY JSON per schema. Return as many issues as you reasonably can (up to 20),
with diverse locations, and include codeExample & fixedExample for each.
INPUT_START
""" + concat + "\nINPUT_END";
    }

    private String callModel(String model, String userPrompt, long timeoutSec) {
        String requestJson = """
{
  "model": "%s",
  "system": %s,
  "prompt": %s,
  "stream": false,
  "format": "json",
  "options": {
    "temperature": 0.15,
    "num_predict": 900,
    "num_ctx": 4096
  }
}
""".formatted(model, jsonEscapeForBody(SYSTEM_PROMPT), jsonEscapeForBody(userPrompt));

        try {
            return doCall(requestJson, timeoutSec);
        } catch (WebClientRequestException ex) {
            log.warn("Timeout/connect issue with {}, retry once with +20%% timeout", model);
            long t2 = Math.min(300, (long) Math.ceil(timeoutSec * 1.2));
            return doCall(requestJson, t2);
        }
    }

    private String doCall(String requestJson, long timeoutSec) {
        String body = ollamaClient.post()
                .uri("/api/generate")
                .contentType(MediaType.APPLICATION_JSON)
                .accept(MediaType.APPLICATION_JSON)
                .bodyValue(requestJson)
                .retrieve()
                .bodyToMono(String.class)
                .timeout(Duration.ofSeconds(timeoutSec))
                .block();

        if (body == null) {
            throw new IllegalStateException("Empty response from LLM");
        }

        String extracted = JsonUtils.tryExtractOllamaResponseField(body);
        return extracted != null ? extracted : body;
    }

    private SecResponseDto decodeToDto(String body) {
        if (body == null || body.isBlank()) {
            SecResponseDto dto = new SecResponseDto();
            dto.setSummary("Пустой ответ от модели.");
            dto.setIssues(List.of());
            return dto;
        }

        try {
            return om.readValue(body, SecResponseDto.class);
        } catch (Exception e1) {
            log.debug("Direct JSON parse failed: {}", e1.toString());
        }

        String onlyJson = JsonUtils.extractJsonObject(body);
        if (onlyJson != null) {
            try {
                return om.readValue(onlyJson, SecResponseDto.class);
            } catch (Exception e2) {
                log.debug("extractJsonObject parse failed: {}", e2.toString());
            }

            try {
                String cleaned = JsonUtils.finalClean(onlyJson);
                return om.readValue(cleaned, SecResponseDto.class);
            } catch (Exception e3) {
                log.debug("finalClean parse failed: {}", e3.toString());
            }
        }

        SecResponseDto dto = new SecResponseDto();
        String snippet = body.substring(0, Math.min(body.length(), 500));
        dto.setSummary(
                "Модель вернула невалидный JSON, поэтому структурный разбор не удался. " +
                        "Сырой ответ (обрезан):\n" + snippet
        );
        dto.setIssues(List.of());
        return dto;
    }

    private static String jsonEscapeForBody(String s) {
        return "\"" + s.replace("\\", "\\\\").replace("\"", "\\\"")
                .replace("\r", "\\r").replace("\n", "\\n") + "\"";
    }

    private static String nz(String s) {
        return (s == null) ? "" : s;
    }

    private static String trim(String s, int max) {
        if (s == null) return "";
        return s.length() <= max ? s : s.substring(0, max);
    }

    public SecResponseDto analyzeSmart(SecRequestDto req, AnalysisMode mode) {
        if (mode == AnalysisMode.FAST) {
            return secAnalyze(req);
        }

        SecResponseDto dto = analyzeChunked(req);

        if (dto == null || dto.getIssues() == null || dto.getIssues().isEmpty()) {
            SecResponseDto heur = secAnalyze(req);
            String baseSummary = (dto == null || dto.getSummary() == null || dto.getSummary().isBlank())
                    ? "Low visible HTML (SPA/auth/redirect). Heuristics only."
                    : dto.getSummary() + " • Heuristics added (low signal).";
            heur.setSummary(baseSummary);
            return heur;
        }

        return dto;
    }
}
