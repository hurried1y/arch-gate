package com.example.order.pipeline;

import com.example.order.codec.OrderDecoder;
import com.example.order.model.OrderEvent;

public class OrderProcessor {

    private final OrderDecoder decoder;

    public OrderProcessor(OrderDecoder decoder) {
        this.decoder = decoder;
    }

    public OrderEvent process(String raw) {
        return decoder.decode(raw);
    }
}
