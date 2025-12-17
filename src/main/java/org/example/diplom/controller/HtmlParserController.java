package org.example.diplom.controller;

import com.github.benmanes.caffeine.cache.Cache;
import lombok.RequiredArgsConstructor;
import org.example.diplom.ai.AiService;
import org.example.diplom.ai.dto.SecRequestDto;
import org.example.diplom.ai.dto.SecResponseDto;
import org.example.diplom.history.ScanResultService;
import org.jsoup.Connection;
import org.jsoup.Jsoup;
import org.jsoup.nodes.Document;
import org.jsoup.nodes.Element;
import org.jsoup.select.Elements;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;

import java.io.IOException;

@Controller
@RequiredArgsConstructor
public class HtmlParserController {

    private final AiService ai;
    private final Cache<String, SecResponseDto> cache;
    private final ScanResultService scanResultService;

    private static final int MAX_EXTERNAL_SCRIPTS = 5;
    private static final int MAX_EXTERNAL_STYLES  = 3;
    private static final int EXT_FETCH_BYTES      = 80_000;

    @GetMapping("/")
    public String index() { return "index"; }

    @PostMapping("/parse")
    public String parseUrl(@RequestParam String url,
                           @RequestParam(name="deep", required=false, defaultValue="false") boolean deepFetch,
                           Model model) {
        try {
            Connection conn = Jsoup.connect(url)
                    .userAgent("Mozilla/5.0 (Analyzer) JSoup")
                    .referrer("https://www.google.com/")
                    .followRedirects(true)
                    .timeout(12_000)
                    .maxBodySize(2 * 1024 * 1024); // 2 MB

            Document doc = conn.get();

            StringBuilder scripts = new StringBuilder();
            Elements scriptTags = doc.select("script");

            int fetchedJs = 0;
            for (Element script : scriptTags) {
                if (script.hasAttr("src")) {
                    String src = script.absUrl("src");
                    scripts.append("// src: ").append(src).append("\n");
                    if (deepFetch && fetchedJs < MAX_EXTERNAL_SCRIPTS) {
                        try {
                            String js = Jsoup.connect(src)
                                    .ignoreContentType(true)
                                    .timeout(8000)
                                    .maxBodySize(EXT_FETCH_BYTES)
                                    .get()
                                    .text();
                            scripts.append("/* inline-fetch */\n")
                                    .append(cut(js, 4000))
                                    .append("\n\n");
                            fetchedJs++;
                        } catch (Exception ignore) {}
                    }
                } else {
                    String code = script.html();
                    scripts.append(cut(code, 4000)).append("\n\n");
                }
                script.remove();
            }

            StringBuilder styles = new StringBuilder();
            Elements styleTags = doc.select("style");
            for (Element style : styleTags) {
                styles.append(cut(style.html(), 3000)).append("\n\n");
                style.remove();
            }

            if (deepFetch) {
                int fetchedCss = 0;
                for (Element link : doc.select("link[rel=stylesheet]")) {
                    String href = link.absUrl("href");
                    if (href.isBlank()) continue;
                    styles.append("/* href: ").append(href).append(" */\n");
                    if (fetchedCss < MAX_EXTERNAL_STYLES) {
                        try {
                            String css = Jsoup.connect(href)
                                    .ignoreContentType(true)
                                    .timeout(8000)
                                    .maxBodySize(EXT_FETCH_BYTES)
                                    .get()
                                    .text();
                            styles.append(cut(css, 3000)).append("\n\n");
                            fetchedCss++;
                        } catch (Exception ignore) {}
                    }
                }
            }

            Element head = doc.head() != null ? doc.head().clone() : new Element("head");
            Element body = doc.body() != null ? doc.body().clone() : new Element("body");

            model.addAttribute("url", url);
            model.addAttribute("head", head.html());
            model.addAttribute("body", body.html());
            model.addAttribute("scripts", scripts.toString());
            model.addAttribute("styles", styles.toString());
            model.addAttribute("deep", deepFetch);

        } catch (IOException e) {
            model.addAttribute("error", "Ошибка загрузки: " + e.getMessage());
        }
        return "index";
    }

    @PostMapping("/analyze")
    public String analyze(@RequestParam String url,
                          @RequestParam String head,
                          @RequestParam String body,
                          @RequestParam String scripts,
                          @RequestParam(required = false) String styles,
                          Model model) {

        model.addAttribute("url", url);
        model.addAttribute("head", head);
        model.addAttribute("body", body);
        model.addAttribute("scripts", scripts);
        model.addAttribute("styles", styles == null ? "" : styles);

        try {
            SecRequestDto req = new SecRequestDto();
            req.setUrl(url);
            req.setHead(head);
            req.setBody(body);
            req.setScripts(scripts);
            req.setStyles(styles == null ? "" : styles);
            req.setActiveBlock("AUTO");

            String cacheKey = (url + "|" + Integer.toHexString((head + body + scripts + (styles == null ? "" : styles)).hashCode()));
            SecResponseDto dto = cache.getIfPresent(cacheKey);
            if (dto == null) {
                dto = ai.analyzeChunked(req);

                if (dto == null || dto.getIssues() == null || dto.getIssues().isEmpty()) {
                    SecResponseDto heur = ai.secAnalyze(req);
                    heur.setSummary((dto == null || dto.getSummary() == null || dto.getSummary().isBlank())
                            ? "Для страницы мало видимого HTML (SPA/авторизация/редирект). Показаны эвристики."
                            : dto.getSummary() + " • Показаны эвристики (мало сигнала).");
                    dto = heur;
                }

                cache.put(cacheKey, dto);
            }
            scanResultService.saveScan(url, dto);
            model.addAttribute("aiResult", dto);
            model.addAttribute("cacheKey", cacheKey);
        } catch (Exception e) {
            model.addAttribute("error", "AI error: " + e.getMessage());
        }
        return "index";
    }

    private String cut(String s, int max) {
        if (s == null) return "";
        return s.length() > max ? s.substring(0, max) + "\n/* TRUNCATED */" : s;
    }
}
