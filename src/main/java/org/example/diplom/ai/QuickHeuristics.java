package org.example.diplom.ai;

import org.example.diplom.ai.dto.SecRequestDto;
import org.example.diplom.ai.dto.SecResponseDto;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public final class QuickHeuristics {

    private QuickHeuristics() {}

    public static SecResponseDto from(SecRequestDto req) { return from(req, 12); }

    public static SecResponseDto from(SecRequestDto req, int maxItems) {
        String head = nz(req.getHead());
        String body = nz(req.getBody());
        String scripts = nz(req.getScripts());
        String styles = nz(req.getStyles());

        List<SecResponseDto.Issue> issues = new ArrayList<>();

        if (Pattern.compile("target\\s*=\\s*\"?_blank\"?", Pattern.CASE_INSENSITIVE).matcher(body).find()) {
            issues.add(issue(
                    "LOW", "BODY", "A05:2021-Security Misconfiguration",
                    "Links using target=\"_blank\" without rel=\"noopener noreferrer\" may lead to reverse tabnabbing.",
                    "Add rel=\"noopener noreferrer\" to all links that use target=\"_blank\".",
                    extract(body, "<a", 6),
                    "<a href=\"...\" target=\"_blank\" rel=\"noopener noreferrer\">Link</a>"
            ));
        }

        if (Pattern.compile("\\son[a-z]+\\s*=", Pattern.CASE_INSENSITIVE).matcher(body + scripts).find()) {
            issues.add(issue(
                    "MEDIUM", "BODY", "A03:2021-Injection",
                    "Inline event handlers (on*) are used, which increases XSS risk when untrusted data is present.",
                    "Move handlers to JS via addEventListener; disallow inline scripts with CSP.",
                    extract(body + scripts, " on", 8),
                    "element.addEventListener('click', handler);"
            ));
        }

        if (Pattern.compile("\\beval\\s*\\(", Pattern.CASE_INSENSITIVE).matcher(scripts).find()
                || Pattern.compile("new\\s+Function\\s*\\(", Pattern.CASE_INSENSITIVE).matcher(scripts).find()
                || Pattern.compile("document\\.write\\s*\\(", Pattern.CASE_INSENSITIVE).matcher(scripts).find()) {
            issues.add(issue(
                    "HIGH", "SCRIPTS", "A03:2021-Injection",
                    "Unsafe JS constructs (eval/new Function/document.write) increase the risk of XSS.",
                    "Avoid these APIs; use safe alternatives and proper escaping/sanitization.",
                    extract(scripts, "eval", 8),
                    "// remove eval/new Function/document.write and use safe APIs"
            ));
        }

        if (!Pattern.compile("charset\\s*=\\s*\"?utf-?8\"?", Pattern.CASE_INSENSITIVE).matcher(head).find()) {
            issues.add(issue(
                    "LOW", "HEAD", "A05:2021-Security Misconfiguration",
                    "The HEAD section does not explicitly specify UTF-8 encoding; this may cause incorrect text decoding.",
                    "Add <meta charset=\"utf-8\"> as the first tag inside <head>.",
                    extract(head, "<meta", 5),
                    "<meta charset=\"utf-8\">"
            ));
        }

        if (Pattern.compile("<form\\b", Pattern.CASE_INSENSITIVE).matcher(body).find()
                && !Pattern.compile("csrf|token", Pattern.CASE_INSENSITIVE).matcher(body).find()) {
            issues.add(issue(
                    "MEDIUM", "BODY", "A01:2021-Broken Access Control",
                    "Forms do not contain obvious indicators of CSRF protection.",
                    "Add server-side CSRF protection and a hidden token field/header.",
                    extract(body, "<form", 8),
                    "<form method=\"post\"><input type=\"hidden\" name=\"_csrf\" value=\"...\"></form>"
            ));
        }

        if (Pattern.compile("href\\s*=\\s*\"http://", Pattern.CASE_INSENSITIVE).matcher(head + body + styles).find()
                || Pattern.compile("url\\(\\s*['\"]?http://", Pattern.CASE_INSENSITIVE).matcher(styles).find()) {
            issues.add(issue(
                    "LOW", "STYLES", "A05:2021-Security Misconfiguration",
                    "Insecure resources over http:// (mixed content) were detected, including in CSS url().",
                    "Use https://; enable Content-Security-Policy: upgrade-insecure-requests.",
                    extract(head + body + styles, "http://", 6),
                    "Content-Security-Policy: upgrade-insecure-requests"
            ));
        }

        boolean hasScriptTags = Pattern.compile("<script\\b", Pattern.CASE_INSENSITIVE).matcher(head + body).find();
        boolean hasCspMention = Pattern.compile("Content-Security-Policy", Pattern.CASE_INSENSITIVE).matcher(head).find();
        if (hasScriptTags && !hasCspMention) {
            issues.add(issue(
                    "MEDIUM", "HEAD", "A05:2021-Security Misconfiguration",
                    "The page contains scripts, but there are no visible signs of a Content-Security-Policy (CSP).",
                    "Configure CSP on the server (Content-Security-Policy header) to restrict script sources.",
                    extract(head + body, "<script", 5),
                    "Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none';"
            ));
        }

        Pattern pwdInputPattern = Pattern.compile(
                "<input[^>]*type\\s*=\\s*\"?password\"?[^>]*>",
                Pattern.CASE_INSENSITIVE
        );
        Matcher pwdMatcher = pwdInputPattern.matcher(body);
        if (pwdMatcher.find()) {
            String tag = pwdMatcher.group();
            boolean hasAutocomplete = Pattern.compile("autocomplete\\s*=", Pattern.CASE_INSENSITIVE)
                    .matcher(tag).find();
            if (!hasAutocomplete) {
                issues.add(issue(
                        "LOW", "BODY", "A05:2021-Security Misconfiguration",
                        "A password field without an autocomplete setting was detected, which may be undesirable for sensitive forms.",
                        "Explicitly set autocomplete=\"off\" or \"new-password\" for password fields if required.",
                        tag,
                        "<input type=\"password\" name=\"password\" autocomplete=\"new-password\">"
                ));
            }
        }

        Pattern possiblePwdByName = Pattern.compile(
                "<input[^>]*(name\\s*=\\s*\"?(password|passwd|pass)\"?)[^>]*>",
                Pattern.CASE_INSENSITIVE
        );
        Matcher namePwdMatcher = possiblePwdByName.matcher(body);
        if (namePwdMatcher.find()) {
            String tag = namePwdMatcher.group();
            boolean isPasswordType = Pattern.compile("type\\s*=\\s*\"?password\"?",
                    Pattern.CASE_INSENSITIVE).matcher(tag).find();
            if (!isPasswordType) {
                issues.add(issue(
                        "MEDIUM", "BODY", "A02:2021-Cryptographic Failures",
                        "It looks like the password field is implemented as a regular text input.",
                        "Use type=\"password\" for password inputs to mask entry and reduce accidental exposure.",
                        tag,
                        "<input type=\"password\" name=\"password\">"
                ));
            }
        }

        Pattern formGetWithPwd = Pattern.compile(
                "<form[^>]*method\\s*=\\s*\"?get\"?[^>]*>.*?<input[^>]*type\\s*=\\s*\"?password\"?[^>]*>",
                Pattern.CASE_INSENSITIVE | Pattern.DOTALL
        );
        if (formGetWithPwd.matcher(body).find()) {
            issues.add(issue(
                    "MEDIUM", "BODY", "A01:2021-Broken Access Control",
                    "A form using the GET method contains a password field — the password may end up in the URL and logs.",
                    "Use POST for authentication forms and avoid sending passwords in URLs.",
                    extract(body, "<form", 10),
                    "<form method=\"post\"><input type=\"password\" name=\"password\"></form>"
            ));
        }

        Pattern iframePattern = Pattern.compile("<iframe[^>]*>", Pattern.CASE_INSENSITIVE);
        Matcher iframeMatcher = iframePattern.matcher(body);
        while (iframeMatcher.find()) {
            String tag = iframeMatcher.group();
            boolean hasSandbox = Pattern.compile("sandbox\\b", Pattern.CASE_INSENSITIVE).matcher(tag).find();
            boolean externalSrc = Pattern.compile("src\\s*=\\s*\"?(https?:)?//", Pattern.CASE_INSENSITIVE)
                    .matcher(tag).find();
            if (externalSrc && !hasSandbox) {
                issues.add(issue(
                        "MEDIUM", "BODY", "A05:2021-Security Misconfiguration",
                        "An embedded iframe with an external source without sandbox increases the risk of clickjacking and content abuse.",
                        "Add the sandbox attribute to the iframe or restrict external embedding.",
                        tag,
                        "<iframe src=\"https://example.com\" sandbox></iframe>"
                ));
                break;
            }
        }

        if (Pattern.compile("jquery-1\\.", Pattern.CASE_INSENSITIVE)
                .matcher(head + body + scripts).find()) {
            issues.add(issue(
                    "MEDIUM", "SCRIPTS", "A06:2021-Vulnerable and Outdated Components",
                    "A suspiciously old jQuery 1.x version was detected, which may contain known vulnerabilities.",
                    "Upgrade jQuery to a currently supported version and regularly scan dependencies for vulnerabilities.",
                    extract(head + body + scripts, "jquery-1", 6),
                    "<script src=\"https://code.jquery.com/jquery-3.7.1.min.js\"></script>"
            ));
        }

        if (maxItems > 0 && issues.size() > maxItems) {
            issues = issues.subList(0, maxItems);
        }

        SecResponseDto dto = new SecResponseDto();
        dto.setSummary("Heuristic analysis: potential issues found in HEAD/BODY/SCRIPTS/STYLES (extended check template).");
        dto.setIssues(issues);
        return dto;
    }

    public static SecResponseDto emptyDefault() { return from(blank(), 1); }
    static SecRequestDto blank() { return new SecRequestDto(); }

    private static SecResponseDto.Issue issue(
            String severity, String location, String owasp, String desc, String rec, String code, String fixed
    ) {
        SecResponseDto.Issue i = new SecResponseDto.Issue();
        i.setSeverity(severity);
        i.setLocation(location);
        i.setOwasp_top10(owasp);
        i.setDescription(desc);
        i.setRecommendation(rec);
        i.setCodeExample(code);
        i.setFixedExample(fixed);
        return i;
    }

    private static String nz(String s) { return s == null ? "" : s; }

    private static String extract(String hay, String needle, int maxLines) {
        if (hay == null || hay.isEmpty()) return "";
        int idx = hay.toLowerCase().indexOf(needle.toLowerCase());
        if (idx < 0) idx = 0;
        int start = Math.max(0, idx - 120);
        int end = Math.min(hay.length(), idx + 300);
        String slice = hay.substring(start, end);
        String[] lines = slice.split("\\R", -1);
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < Math.min(maxLines, lines.length); i++) sb.append(lines[i]).append("\n");
        return sb.toString().trim();
    }
}