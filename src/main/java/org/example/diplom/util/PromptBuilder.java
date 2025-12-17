package org.example.diplom.util;

public class PromptBuilder {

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
Return UP TO %d issues.
If there is non-trivial content, you should normally report SEVERAL issues
(3 or more) when possible, but keep them realistic and not invented.
Treat not only critical exploits, but also weaker patterns, missing hardening,
and bad security practices as separate issues.
Only return 0 issues when there are truly no meaningful security concerns or
almost no signal.
""";


    private static String cut(String s, int max) {
        if (s == null) return "";
        return s.length() > max ? s.substring(0, max) : s;
    }

    private static String slim(String s) {
        if (s == null) return "";
        return s.replaceAll("(?s)<!--.*?-->", " ")
                .replaceAll("data:[^\"'\\s]{200,}", "data:…")
                .replaceAll("[\\t\\x0B\\f\\r ]{2,}", " ");
    }

    public static String buildStrictPrompt(String url, String block, String content, int maxFindings) {
        String ctx = cut(slim(content), 16000);
        String schemaPart = SCHEMA_SNIPPET.formatted(maxFindings);

        return """
You are a strict JSON emitter.
OUTPUT RULES:
- Output ONLY a single raw JSON object valid for Jackson.
- No prose, no markdown, no comments.
- Double-quoted keys/strings, no trailing commas.
- All natural-language text MUST be in English.
- If you cannot produce JSON, output {}.

%s

TASK:
You are performing a detailed but realistic security review.
Analyze only the %s block of the HTML page.
Find up to %d clear security-related issues (you may return fewer if there is little signal).
Include not only obvious exploits, but also weaker patterns, missing security
headers, lack of validation, missing hardening, etc.

For each issue:
- "severity": HIGH, MEDIUM or LOW.
- "location": always "%s" for this request.
- "description": 1–2 sentences in English explaining what is wrong and why it is dangerous.
- "recommendation": 1–3 sentences in English describing how to fix or mitigate it.
- "owasp_top10": in the format "Axx:2021-Name", for example "A03:2021-Injection".
- "codeExample": a short vulnerable snippet (<=12 lines).
- "fixedExample": a short fixed snippet (<=12 lines).

If there are no obvious problems, still return JSON following the schema, but with "issues": [].

ANALYSIS CONTEXT
URL: %s

BLOCK=%s START
%s
BLOCK=%s END

Remember: return ONLY the JSON object, no explanations.
""".formatted(
                schemaPart,
                block,
                maxFindings,
                block,
                nz(url),
                block,
                ctx,
                block
        );
    }

    public static String buildUrlPrompt(String url, int maxFindings) {
        String schemaPart = SCHEMA_SNIPPET.formatted(maxFindings);

        return """
You are a strict JSON emitter.
OUTPUT RULES:
- Output ONLY a single raw JSON object valid for Jackson.
- No prose, no markdown, no comments.
- Double-quoted keys/strings, no trailing commas.
- All natural-language text MUST be in English.
- If you cannot produce JSON, output {}.

%s

TASK:
You are performing a detailed security review of the URL.
Check only the URL itself and obvious patterns (subdomains, debug paths,
http vs https, suspicious parameters, missing versioning, etc.).
Find up to %d issues. Treat each independent weakness or bad practice
as a separate issue.
For this request:
- "location" MUST ALWAYS be "URL" for each issue.
- Fill all fields exactly as in the schema, in English.

If there are no obvious problems, return JSON with a "summary" and "issues": [].

URL: %s

Remember: return ONLY the JSON object, no explanations.
""".formatted(
                schemaPart,
                maxFindings,
                nz(url)
        );
    }

    public static String buildPrompt(String url, String head, String body, String scripts, String styles) {
        String h = cut(slim(nz(head)), 4000);
        int base = (nz(body).length() + nz(scripts).length()) > 15000 ? 8000 : 12000;
        String b  = cut(slim(nz(body)), base);
        String js = cut(slim(nz(scripts)), base / 2);
        String css= cut(slim(nz(styles)), 3000);

        return ("URL:" + nz(url) + "\nH:" + h + "\nB:" + b + "\nJS:" + js + "\nCSS:" + css);
    }

    private static String nz(String s) { return s == null ? "" : s; }
}
