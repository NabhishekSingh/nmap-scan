package com.nabhishek.portscan.scan;

import com.nabhishek.portscan.domain.PortResult;
import com.nabhishek.portscan.domain.PortState;
import com.nabhishek.portscan.domain.Protocol;
import com.nabhishek.portscan.scan.ScanExecutionException.Reason;
import org.springframework.stereotype.Component;
import org.w3c.dom.Element;
import org.xml.sax.InputSource;
import org.xml.sax.helpers.DefaultHandler;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.StringReader;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

import static com.nabhishek.portscan.scan.NmapXml.attr;
import static com.nabhishek.portscan.scan.NmapXml.child;
import static com.nabhishek.portscan.scan.NmapXml.children;
import static com.nabhishek.portscan.scan.NmapXml.portList;

/**
 * Turns nmap's XML into port results. Either the whole document is understood or it throws:
 * it never returns partial results, because a partial parse feeding a diff would report ports
 * as gone when we simply failed to read them.
 */
@Component
public final class NmapXmlParser {

    /** nmap always emits exactly this bare DOCTYPE, with no internal subset. */
    private static final String NMAP_DOCTYPE = "<!DOCTYPE nmaprun>";

    public record ParsedScan(String nmapVersion, Instant startedAt, Instant finishedAt,
                             boolean hostUp, List<PortResult> ports) {
    }

    public ParsedScan parse(String xml) throws ScanExecutionException {
        try {
            return read(toDocumentRoot(xml));
        } catch (ScanExecutionException e) {
            throw e;
        } catch (Exception e) {
            throw new ScanExecutionException(Reason.PARSE_ERROR, "unreadable nmap XML: " + e.getMessage(), e);
        }
    }

    private ParsedScan read(Element root) throws ScanExecutionException {
        if (!"nmaprun".equals(root.getTagName())) {
            throw new ScanExecutionException(Reason.PARSE_ERROR, "root element is <" + root.getTagName() + ">, not <nmaprun>");
        }
        // nmap writes <runstats> last. Without it the run did not finish, whatever else is there.
        Element finished = child(root, "runstats").flatMap(r -> child(r, "finished"))
                .orElseThrow(() -> new ScanExecutionException(Reason.PARSE_ERROR, "nmap did not finish (no <runstats>)"));
        if ("error".equals(finished.getAttribute("exit"))) {
            throw new ScanExecutionException(Reason.NMAP_ERROR, attr(finished, "errormsg"));
        }
        String version = attr(root, "version");
        Instant started = epoch(attr(root, "start"));
        Instant ended = epoch(attr(finished, "time"));

        List<Element> hosts = children(root, "host");
        if (hosts.isEmpty()) {
            // nmap ran but scanned nothing: the only way that happens is a target that didn't resolve.
            throw new ScanExecutionException(Reason.UNRESOLVABLE, null);
        }
        if (hosts.size() > 1) {
            throw new ScanExecutionException(Reason.PARSE_ERROR, "expected one host, nmap reported " + hosts.size());
        }
        Element host = hosts.getFirst();
        String hostState = child(host, "status").map(s -> s.getAttribute("state")).orElse("");
        if ("down".equals(hostState)) {
            return new ParsedScan(version, started, ended, false, List.of()); // a real answer, not a failure
        }
        Element ports = child(host, "ports").orElse(null);
        if (ports == null || "true".equals(host.getAttribute("timedout"))) {
            // With -Pn a host is always "up"; one with no <ports> is one nmap gave up on (--host-timeout).
            throw new ScanExecutionException(Reason.TIMEOUT, "nmap gave up on the host before finishing; results would be partial");
        }
        return new ParsedScan(version, started, ended, true, readPorts(root, ports));
    }

    private static List<PortResult> readPorts(Element root, Element ports) {
        List<PortResult> results = new ArrayList<>();
        Set<String> listed = new HashSet<>();
        for (Element port : children(ports, "port")) {
            PortResult result = new PortResult(
                    Integer.parseInt(port.getAttribute("portid")),
                    protocol(port.getAttribute("protocol")),
                    PortState.fromNmap(child(port, "state").map(s -> s.getAttribute("state")).orElse(null)),
                    child(port, "service").map(s -> attr(s, "name")).orElse(null),
                    child(port, "service").map(NmapXmlParser::versionString).orElse(null));
            results.add(result);
            listed.add(result.port() + "/" + result.protocol());
        }
        results.addAll(collapsedPorts(root, ports, listed));
        return results;
    }

    /**
     * nmap folds ports that share a common state into {@code <extraports state="closed" count="1021">}.
     * Those ports have a known state, and dropping them would hide exactly the changes a diff must
     * catch (a port going from OPEN into the big CLOSED/FILTERED group, or out of it).
     * nmap 7.9x lists the folded ports in {@code extrareasons@ports}. nmap 7.80 does not, but if
     * there is only one folded state, every scanned port that isn't listed individually is in it.
     * With several folded states and no port lists we can't attribute them, so we leave them out:
     * a missing port is "unknown" to the diff, never "closed".
     */
    private static List<PortResult> collapsedPorts(Element root, Element ports, Set<String> listed) {
        List<Element> extras = children(ports, "extraports");
        boolean nmapListedThem = extras.stream().flatMap(e -> children(e, "extrareasons").stream())
                .allMatch(r -> r.hasAttribute("ports") && r.hasAttribute("proto"));
        List<PortResult> results = new ArrayList<>();
        if (!extras.isEmpty() && nmapListedThem) {
            for (Element extra : extras) {
                PortState state = PortState.fromNmap(extra.getAttribute("state"));
                for (Element reasons : children(extra, "extrareasons")) {
                    Protocol protocol = protocol(reasons.getAttribute("proto"));
                    portList(reasons.getAttribute("ports"))
                            .forEach(p -> results.add(new PortResult(p, protocol, state, null, null)));
                }
            }
        } else if (extras.size() == 1) {
            PortState state = PortState.fromNmap(extras.getFirst().getAttribute("state"));
            for (Element info : children(root, "scaninfo")) {
                Protocol protocol = protocol(info.getAttribute("protocol"));
                portList(info.getAttribute("services")).filter(p -> !listed.contains(p + "/" + protocol))
                        .forEach(p -> results.add(new PortResult(p, protocol, state, null, null)));
            }
        }
        return results;
    }

    /** "OpenSSH" + "6.6.1p1" -> "OpenSSH 6.6.1p1"; null when nmap reported neither. */
    private static String versionString(Element service) {
        String joined = (service.getAttribute("product") + " " + service.getAttribute("version")).strip();
        return joined.isEmpty() ? null : joined;
    }

    private static Protocol protocol(String raw) {
        return Protocol.valueOf(raw.toUpperCase(Locale.ROOT));
    }

    private static Instant epoch(String seconds) {
        return seconds == null ? null : Instant.ofEpochSecond(Long.parseLong(seconds));
    }

    /**
     * XXE hardening. The input comes from a subprocess we launched, not from a user, but defence in
     * depth is the point: DOCTYPEs are refused outright, external entities and XInclude are off.
     * nmap's own bare DOCTYPE is stripped first (exact literal match), so any other DOCTYPE,
     * such as one declaring entities, still fails the parse.
     */
    private static Element toDocumentRoot(String xml) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
        factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
        factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        factory.setXIncludeAware(false);
        factory.setExpandEntityReferences(false);
        DocumentBuilder builder = factory.newDocumentBuilder();
        builder.setErrorHandler(new DefaultHandler()); // throw on fatal errors instead of printing to stderr
        String withoutNmapDoctype = xml.replace(NMAP_DOCTYPE, "");
        return builder.parse(new InputSource(new StringReader(withoutNmapDoctype))).getDocumentElement();
    }
}
