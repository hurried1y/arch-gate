package com.example.order.codec;

import com.example.order.model.OrderEvent;

public class OrderDecoder {

    public OrderEvent decode(String payload) {
        String[] parts = payload.split(":");
        return new OrderEvent(parts[0], Long.parseLong(parts[1]));
    }
}
