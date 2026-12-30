package com.example.order.model;

public record OrderEvent(String orderId, long amountCents) {
}
