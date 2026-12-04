package com.nabhishek.portscan.api.dto;

/** The one error shape, RFC 7807 style, served as application/problem+json. */
public record ApiError(String type, String title, int status, String detail, String instance) {
}
