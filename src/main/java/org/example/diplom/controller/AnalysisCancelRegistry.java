package org.example.diplom.controller;

import org.springframework.stereotype.Component;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Future;

@Component
public class AnalysisCancelRegistry {

    private final Map<String, Future<?>> tasks = new ConcurrentHashMap<>();

    public void register(String key, Future<?> future) {
        if (key != null && future != null) {
            tasks.put(key, future);
        }
    }

    public void cancel(String key) {
        Future<?> f = tasks.remove(key);
        if (f != null) {
            f.cancel(true);
        }
    }

    public void clear(String key) {
        tasks.remove(key);
    }
}
