package org.example.diplom.history;

import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

@Controller
@RequestMapping("/history")
@RequiredArgsConstructor
public class HistoryController {

    private final ScanResultService service;

    @GetMapping
    public String list(@RequestParam(value = "q", required = false) String q,
                       Model model) {
        var items = (q == null || q.isBlank())
                ? service.latest(20)
                : service.search(q);

        model.addAttribute("items", items);
        model.addAttribute("q", q == null ? "" : q);
        return "history";
    }

    @GetMapping("/{id}")
    public String details(@PathVariable Long id, Model model) {
        var scan = service.findOne(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
        model.addAttribute("scan", scan);
        return "history-detail";
    }
}
