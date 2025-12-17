package org.example.diplom.ai.dto;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.RequestBody;


public class SecRequestDto {
    @NotBlank

    private String url;
    private String head;
    private String body;
    private String scripts;
    private String styles;
    private String activeBlock;

    public String getUrl() {
        return url;
    }
    public void setUrl(String url) {
        this.url = url;
    }

    public String getHead() {
        return head;
    }
    public void setHead(String head) {
        this.head = head;
    }

    public String getBody() {
        return body;
    }
    public void setBody(String body) {
        this.body = body;
    }

    public String getScripts() {
        return scripts;
    }
    public void setScripts(String scripts) {
        this.scripts = scripts;
    }

    public String getStyles() {
        return styles;
    }
    public void setStyles(String styles) {
        this.styles = styles;
    }

    public void setActiveBlock(String activeBlock) {
        this.activeBlock = activeBlock;
    }

}
