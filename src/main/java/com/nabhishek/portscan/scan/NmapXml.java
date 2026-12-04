package com.nabhishek.portscan.scan;

import org.w3c.dom.Element;
import org.w3c.dom.Node;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.stream.IntStream;
import java.util.stream.Stream;

/** Small DOM helpers for NmapXmlParser, kept apart so the parser reads as nmap logic only. */
final class NmapXml {

    private NmapXml() {
    }

    /** Direct child elements with this tag name (not descendants: nmap nests same-named tags). */
    static List<Element> children(Element parent, String tag) {
        List<Element> found = new ArrayList<>();
        for (Node n = parent.getFirstChild(); n != null; n = n.getNextSibling()) {
            if (n instanceof Element e && e.getTagName().equals(tag)) {
                found.add(e);
            }
        }
        return found;
    }

    static Optional<Element> child(Element parent, String tag) {
        return children(parent, tag).stream().findFirst();
    }

    /** The attribute value, or null when absent or empty (DOM returns "" for missing attributes). */
    static String attr(Element element, String name) {
        String value = element.getAttribute(name);
        return value.isEmpty() ? null : value;
    }

    /** nmap's port list syntax: "22,80" or "1-21,23-79,81-1024". */
    static Stream<Integer> portList(String spec) {
        return Stream.of(spec.split(",")).map(String::strip).filter(s -> !s.isEmpty()).flatMap(part -> {
            int dash = part.indexOf('-');
            if (dash < 0) {
                return Stream.of(Integer.parseInt(part));
            }
            return IntStream.rangeClosed(Integer.parseInt(part.substring(0, dash)),
                    Integer.parseInt(part.substring(dash + 1))).boxed();
        });
    }
}
