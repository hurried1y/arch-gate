package com.example.order;

import com.example.order.codec.OrderDecoder;
import com.example.order.model.OrderEvent;
import com.example.order.pipeline.OrderProcessor;

public class OrderService {

    private final OrderProcessor processor;

    public OrderService() {
        this.processor = new OrderProcessor(new OrderDecoder());
    }

    public OrderEvent ingest(String raw) {
        return processor.process(raw);
    }
}
