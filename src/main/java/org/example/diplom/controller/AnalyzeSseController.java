package org.example.diplom.controller;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.github.benmanes.caffeine.cache.Cache;
import lombok.RequiredArgsConstructor;
import org.example.diplom.ai.AiService;
import org.example.diplom.ai.AnalysisMode;
import org.example.diplom.ai.dto.SecRequestDto;
import org.example.diplom.ai.dto.SecResponseDto;
import org.example.diplom.config.SecurityAnalyticsUtil;
import org.example.diplom.history.ScanResultService;
import org.example.diplom.util.PromptBuilder;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

import java.io.IOException;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.*;

@RestController
@RequiredArgsConstructor
public class AnalyzeSseController {

    private final AiService ai;
    private final Cache<String, SecResponseDto> analyzeCache;
    private final Cache<String, Map<String, String>> payloadCache;
    private final ScanResultService scanResultService;
    private final AnalysisCancelRegistry cancelRegistry;

    private final ObjectMapper om = new ObjectMapper();

    private final ExecutorService analysisExecutor = Executors.newCachedThreadPool(r -> {
        Thread t = new Thread(r, "analysis-worker");
        t.setDaemon(true);
        return t;
    });

    @PostMapping(
            path = "/analyze/payload",
            consumes = { MediaType.APPLICATION_FORM_URLENCODED_VALUE, MediaType.MULTIPART_FORM_DATA_VALUE },
            produces = MediaType.APPLICATION_JSON_VALUE
    )
    public Map<String, String> uploadPayload(
            @RequestParam String url,
            @RequestParam String head,
            @RequestParam String body,
            @RequestParam String scripts,
            @RequestParam String styles,
            @RequestParam(name = "mode", required = false, defaultValue = "FULL") String mode
    ) {
        String key = UUID.randomUUID().toString();
        payloadCache.put(key, Map.of(
                "url", url,
                "head", head,
                "body", body,
                "scripts", scripts,
                "styles", styles,
                "mode", mode
        ));
        return Map.of("key", key);
    }

    @GetMapping(value = "/analyze/stream", produces = MediaType.TEXT_EVENT_STREAM_VALUE)
    public SseEmitter analyzeStream(@RequestParam String key) {
        long timeoutMs = 600_000L;
        SseEmitter emitter = new SseEmitter(timeoutMs);

        Map<String, String> payload = payloadCache.getIfPresent(key);
        if (payload == null) {
            tryCompleteWithError(emitter, "error: missing key");
            return emitter;
        }

        final String url     = payload.getOrDefault("url", "");
        final String head    = payload.getOrDefault("head", "");
        final String body    = payload.getOrDefault("body", "");
        final String scripts = payload.getOrDefault("scripts", "");
        final String styles  = payload.getOrDefault("styles", "");
        final AnalysisMode mode = resolveMode(payload.getOrDefault("mode", "FULL"));

        final String prompt   = PromptBuilder.buildPrompt(url, head, body, scripts, styles);
        final String cacheKey = url + "|" + Integer.toHexString(prompt.hashCode());

        final SecResponseDto cached = analyzeCache.getIfPresent(cacheKey);

        trySend(emitter, "stage: parsing");
        trySend(emitter, "stage: prompt");
        trySend(emitter, "stage: ai_call");

        final ScheduledExecutorService heart = startHeartbeat(emitter);

        emitter.onCompletion(() -> {
            stopHeartbeat(heart);
            cancelRegistry.cancel(key);
        });
        emitter.onTimeout(() -> {
            stopHeartbeat(heart);
            cancelRegistry.cancel(key);
        });
        emitter.onError(ex -> {
            stopHeartbeat(heart);
            cancelRegistry.cancel(key);
        });

        Future<?> future = analysisExecutor.submit(() -> {
            try {
                SecRequestDto req = makeReq(url, head, body, scripts, styles);
                SecResponseDto dto;

                if (cached != null && mode == AnalysisMode.FULL) {
                    dto = cached;
                } else {
                    dto = ai.analyzeSmart(req, mode);
                }

                if (Thread.currentThread().isInterrupted()) {
                    tryCompleteWithError(emitter, "error: cancelled by user");
                    return;
                }

                SecurityAnalyticsUtil.enrich(dto);

                if (mode == AnalysisMode.FULL) {
                    analyzeCache.put(cacheKey, dto);
                }

                try {
                    scanResultService.saveScan(url, dto);
                } catch (Exception ex) {
                    ex.printStackTrace();
                }

                if (Thread.currentThread().isInterrupted()) {
                    tryCompleteWithError(emitter, "error: cancelled by user");
                    return;
                }

                trySend(emitter, "stage: done");
                String json = (dto == null) ? "{}" : safeToJson(dto);
                trySend(emitter, "result: " + json);
                emitter.complete();
            } catch (Exception e) {
                if (e instanceof InterruptedException || Thread.currentThread().isInterrupted()) {
                    tryCompleteWithError(emitter, "error: cancelled by user");
                } else {
                    tryCompleteWithError(emitter, "error: " + e.getMessage());
                }
            } finally {
                stopHeartbeat(heart);
                cancelRegistry.clear(key);
            }
        });

        cancelRegistry.register(key, future);

        return emitter;
    }

    @PostMapping("/analyze/cancel")
    public void cancel(@RequestParam String key) {
        cancelRegistry.cancel(key);
    }

    private SecRequestDto makeReq(String url, String head, String body, String scripts, String styles) {
        SecRequestDto req = new SecRequestDto();
        req.setUrl(url);
        req.setHead(head);
        req.setBody(body);
        req.setScripts(scripts);
        req.setStyles(styles);
        req.setActiveBlock("AUTO");
        return req;
    }

    private String safeToJson(Object o) {
        try { return om.writeValueAsString(o); }
        catch (Exception e) { return "{}"; }
    }

    private void trySend(SseEmitter emitter, String data) {
        try { emitter.send(SseEmitter.event().data(data)); } catch (IOException ignored) {}
    }

    private void tryCompleteWithError(SseEmitter emitter, String msg) {
        trySend(emitter, msg);
        try { emitter.complete(); } catch (Exception ignored) {}
    }

    private ScheduledExecutorService startHeartbeat(SseEmitter emitter) {
        ScheduledExecutorService exec = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "sse-heartbeat");
            t.setDaemon(true);
            return t;
        });
        exec.scheduleAtFixedRate(() -> trySend(emitter, "ping: keep-alive"), 15, 15, TimeUnit.SECONDS);
        return exec;
    }

    private AnalysisMode resolveMode(String modeStr) {
        if (modeStr == null) {
            return AnalysisMode.FULL;
        }
        try {
            return AnalysisMode.valueOf(modeStr.toUpperCase());
        } catch (IllegalArgumentException ex) {
            return AnalysisMode.FULL;
        }
    }

    private void stopHeartbeat(ScheduledExecutorService exec) {
        if (exec != null) exec.shutdownNow();
    }
}
