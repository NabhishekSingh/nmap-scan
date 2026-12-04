package com.nabhishek.portscan.validation;

import com.nabhishek.portscan.domain.Target;
import com.nabhishek.portscan.domain.TargetType;
import org.springframework.stereotype.Component;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * The security-critical class: everything that reaches nmap's argv passed through here.
 *
 * <p>The defence is an ALLOWLIST: a target is accepted only if it is a well-formed IPv4 address,
 * IPv6 address or DNS hostname. There is no denylist of "bad characters" to forget an entry in.
 * Because every accepted form starts with a letter, digit or ':', a target can never start with
 * '-' and be read by nmap as an option. Defence in depth: NmapScanExecutor also never uses a shell.
 */
@Component
public final class TargetValidator {

    private static final int MAX_LENGTH = 253;

    /** Strict dotted quad, 0-255 per octet, no leading zeros (which some parsers read as octal). */
    private static final Pattern IPV4 = Pattern.compile(
            "(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)(\\.(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)){3}");

    /** Characters an IPv6 literal may contain. Must start with a hex digit or ':' (see isIpv6). */
    private static final Pattern IPV6_CHARS = Pattern.compile("[0-9A-Fa-f:][0-9A-Fa-f:.]*");

    /** One DNS label: 1-63 letters/digits/hyphens, never starting or ending with a hyphen. */
    private static final String LABEL = "[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?";

    /** Labels separated by single dots, optional trailing dot. "localhost" (no dot) is allowed. */
    private static final Pattern HOSTNAME = Pattern.compile(LABEL + "(?:\\." + LABEL + ")*\\.?");

    private static final Pattern ALL_DIGITS = Pattern.compile("\\d+");

    public Target validate(String raw) throws InvalidTargetException {
        if (raw == null || raw.isBlank()) {
            throw new InvalidTargetException(raw, "target is blank");
        }
        if (raw.length() > MAX_LENGTH) {
            throw new InvalidTargetException(raw, "target is longer than " + MAX_LENGTH + " characters");
        }
        // strip(), not trim(): trim() also removes control characters such as \u0000.
        String value = raw.strip();
        if (value.chars().anyMatch(Character::isWhitespace)) {
            throw new InvalidTargetException(raw, "target contains whitespace");
        }
        // Lower-cased so "Example.COM" and "example.com" share one history (DNS is case-insensitive).
        String normalised = value.toLowerCase(Locale.ROOT);

        if (IPV4.matcher(normalised).matches()) {
            return new Target(normalised, TargetType.IPV4);
        }
        if (isIpv6(normalised)) {
            return new Target(normalised, TargetType.IPV6);
        }
        if (HOSTNAME.matcher(normalised).matches() && !hasNumericTopLevelLabel(normalised)) {
            return new Target(normalised, TargetType.HOSTNAME);
        }
        throw new InvalidTargetException(raw, "not a valid IP address or hostname");
    }

    /**
     * InetAddress is only consulted after a syntactic check guarantees the string is an IPv6
     * literal candidate (contains ':', starts with a hex digit or ':'). For such strings
     * InetAddress parses and never falls back to a DNS lookup, so validation does no I/O.
     * IPv4-mapped forms (::ffff:1.2.3.4) come back as Inet4Address and are rejected on purpose:
     * submit the IPv4 address itself.
     */
    private static boolean isIpv6(String value) {
        if (value.indexOf(':') < 0 || !IPV6_CHARS.matcher(value).matches()) {
            return false;
        }
        try {
            return InetAddress.getByName(value) instanceof Inet6Address;
        } catch (UnknownHostException e) {
            return false;
        }
    }

    /** "999.999.999.999" matches the label syntax but is a broken IP, not a hostname: no TLD is all digits. */
    private static boolean hasNumericTopLevelLabel(String hostname) {
        String withoutTrailingDot = hostname.endsWith(".") ? hostname.substring(0, hostname.length() - 1) : hostname;
        String topLevel = withoutTrailingDot.substring(withoutTrailingDot.lastIndexOf('.') + 1);
        return ALL_DIGITS.matcher(topLevel).matches();
    }
}
