package com.nabhishek.portscan.api;

import com.nabhishek.portscan.api.dto.ApiError;
import com.nabhishek.portscan.validation.InvalidTargetException;
import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.ErrorResponse;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.util.HtmlUtils;

import java.util.concurrent.RejectedExecutionException;

/**
 * Every error leaves as one application/problem+json shape. Anything derived from user input is
 * HTML-escaped, stripped of control characters and truncated before it is echoed back:
 * reflecting raw input is exactly what a security reviewer looks for.
 */
@RestControllerAdvice
public class ApiExceptionHandler {

    private static final Logger log = LoggerFactory.getLogger(ApiExceptionHandler.class);
    private static final String TYPE_BASE = "https://portscan.local/errors/";
    private static final int MAX_ECHO = 100;

    @ExceptionHandler(InvalidTargetException.class)
    ResponseEntity<ApiError> invalidTarget(InvalidTargetException e, HttpServletRequest request) {
        return error(HttpStatus.BAD_REQUEST, "invalid-target", "Invalid target",
                "'" + safeEcho(e.rawInput()) + "' is not a valid IP address or hostname", request);
    }

    /** Bad port range, too many targets, bad paging. These messages never contain raw input. */
    @ExceptionHandler(IllegalArgumentException.class)
    ResponseEntity<ApiError> invalidRequest(IllegalArgumentException e, HttpServletRequest request) {
        return error(HttpStatus.BAD_REQUEST, "invalid-request", "Invalid request", e.getMessage(), request);
    }

    /** Unparseable JSON, unknown scanType, malformed UUID. Jackson's own message may quote input, so it's not echoed. */
    @ExceptionHandler({HttpMessageNotReadableException.class, MethodArgumentTypeMismatchException.class})
    ResponseEntity<ApiError> malformed(Exception e, HttpServletRequest request) {
        return error(HttpStatus.BAD_REQUEST, "malformed-request", "Malformed request",
                "The request body or a parameter could not be read (check JSON syntax, scanType and scan ids)", request);
    }

    @ExceptionHandler(RejectedExecutionException.class)
    ResponseEntity<ApiError> queueFull(RejectedExecutionException e, HttpServletRequest request) {
        ApiError body = new ApiError(TYPE_BASE + "queue-full", "Scan queue is full", 503,
                "Too many scans are waiting. Retry shortly: scans already queued by this request are deduplicated.",
                safeEcho(request.getRequestURI()));
        return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).header(HttpHeaders.RETRY_AFTER, "30")
                .contentType(MediaType.APPLICATION_PROBLEM_JSON).body(body);
    }

    /** Spring's own errors (404 not found, 405, ...) keep their status; anything else is a 500. */
    @ExceptionHandler(Exception.class)
    ResponseEntity<ApiError> fallback(Exception e, HttpServletRequest request) {
        if (e instanceof ErrorResponse framework) {
            HttpStatusCode status = framework.getStatusCode();
            HttpStatus known = HttpStatus.resolve(status.value());
            String title = known == null ? "Error" : known.getReasonPhrase();
            // Our own ResponseStatusException messages only contain validated values and UUIDs.
            String detail = e instanceof ResponseStatusException rse ? rse.getReason() : title;
            return error(status, slug(title), title, detail, request);
        }
        log.error("Unhandled error on {} {}", request.getMethod(), request.getRequestURI(), e);
        return error(HttpStatus.INTERNAL_SERVER_ERROR, "internal-error", "Internal error",
                "Something went wrong on our side; it has been logged", request);
    }

    private static ResponseEntity<ApiError> error(HttpStatusCode status, String type, String title, String detail,
                                                  HttpServletRequest request) {
        ApiError body = new ApiError(TYPE_BASE + type, title, status.value(), detail, safeEcho(request.getRequestURI()));
        return ResponseEntity.status(status).contentType(MediaType.APPLICATION_PROBLEM_JSON).body(body);
    }

    /** Truncate, neutralise control characters (\n, \0, ...), then HTML-escape. */
    static String safeEcho(String raw) {
        if (raw == null) {
            return "";
        }
        String truncated = raw.length() > MAX_ECHO ? raw.substring(0, MAX_ECHO) + "..." : raw;
        StringBuilder visible = new StringBuilder(truncated.length());
        truncated.codePoints().forEach(cp -> visible.appendCodePoint(Character.isISOControl(cp) ? '?' : cp));
        return HtmlUtils.htmlEscape(visible.toString());
    }

    private static String slug(String title) {
        return title.toLowerCase(java.util.Locale.ROOT).replaceAll("[^a-z0-9]+", "-");
    }
}
