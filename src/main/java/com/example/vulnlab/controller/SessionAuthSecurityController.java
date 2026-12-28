package com.example.vulnlab.controller;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;
import org.w3c.dom.Document;
import org.xml.sax.InputSource;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.IOException;
import java.io.StringReader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.*;
import java.util.regex.Pattern;

@RestController
@RequestMapping("/api")
public class SessionAuthSecurityController {

    private final List<byte[]> memoryLeakStore = new ArrayList<>();

    // =========================================================================
    // ENDPOINT AUXILIAR DE AUTENTICACIÓN / GESTIÓN DE ROLES EN SESIÓN
    // =========================================================================

    // Inicia sesión y guarda el usuario y sus roles directamente en HttpSession en el servidor
    @PostMapping("/auth/login")
    public ResponseEntity<Map<String, Object>> login(@RequestParam String username,
                                                     @RequestParam String password,
                                                     HttpServletRequest request) {
        // Invalida sesión previa si existía para evitar session fixation
        HttpSession oldSession = request.getSession(false);
        if (oldSession != null) {
            oldSession.invalidate();
        }

        Set<String> roles;
        if ("admin".equals(username) && "Admin123!".equals(password)) {
            roles = Set.of("ROLE_USER", "ROLE_ADMIN");
        } else if ("user".equals(username) && "User123!".equals(password)) {
            roles = Set.of("ROLE_USER");
        } else {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .body(Map.of("error", "Credenciales inválidas"));
        }

        HttpSession session = request.getSession(true);
        session.setAttribute("AUTHENTICATED_USER", username);
        session.setAttribute("USER_ROLES", roles);

        return ResponseEntity.ok(Map.of(
                "message", "Sesión iniciada correctamente",
                "username", username,
                "roles", roles,
                "sessionId", session.getId()
        ));
    }

    @PostMapping("/auth/logout")
    public ResponseEntity<Map<String, String>> logout(HttpServletRequest request) {
        HttpSession session = request.getSession(false);
        if (session != null) {
            session.invalidate();
        }
        return ResponseEntity.ok(Map.of("message", "Sesión cerrada"));
    }

    // =========================================================================
    // ENDPOINTS VULNERABLES (INTENCIONADOS)
    // =========================================================================

    // 1. VULNERABLE: HTTP Response Splitting (CWE-113)
    // Uso de HttpServletResponse sin sanitizar saltos de línea (CRLF)
    @GetMapping("/redirect-lang")
    public void httpResponseSplitting(@RequestParam(defaultValue = "es") String lang,
                                      HttpServletResponse response) throws IOException {
        response.setHeader("Set-Cookie", "user_lang=" + lang);
        response.addHeader("X-Custom-Lang", lang);
        response.getWriter().write("Idioma configurado: " + lang);
    }

    // 2. VULNERABLE: Unrestricted Upload of File with Dangerous Type (CWE-434)
    // Permite subir cualquier extensión (.jsp, .sh, .exe, .html) en un directorio estático público
    @PostMapping(value = "/upload", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public Map<String, String> uploadFile(@RequestParam("file") MultipartFile file) throws IOException {
        Path uploadDir = Paths.get("src/main/resources/static/uploads");
        Files.createDirectories(uploadDir);

        String originalFilename = file.getOriginalFilename();
        Path destination = uploadDir.resolve(originalFilename);
        Files.write(destination, file.getBytes());

        return Map.of(
                "message", "Archivo subido correctamente",
                "path", "/uploads/" + originalFilename
        );
    }

    // 3. VULNERABLE: Uncontrolled Resource Consumption (CWE-400)
    // Permite asignar memoria arbitraria en heap y ejecutar expresiones regulares vulnerables a ReDoS
    @GetMapping("/resources/allocate")
    public String allocateMemory(@RequestParam(defaultValue = "10") int megabytes,
                                 @RequestParam(required = false) String regexInput) {
        for (int i = 0; i < megabytes; i++) {
            memoryLeakStore.add(new byte[1024 * 1024]);
        }

        boolean matched = false;
        if (regexInput != null) {
            matched = Pattern.matches("^(a+)+$", regexInput);
        }

        return "Bloques asignados: " + memoryLeakStore.size() + " MB | Regex match: " + matched;
    }

    // =========================================================================
    // ENDPOINTS CORREGIDOS / MITIGADOS
    // =========================================================================

    // 4. CORREGIDO: Protección contra Missing Authorization (CWE-862)
    // Verifica en cada petición que exista una HttpSession activa y que los roles almacenados en sesión incluyan ROLE_ADMIN
    @DeleteMapping("/admin/users/{userId}")
    @SuppressWarnings("unchecked")
    public ResponseEntity<Map<String, Object>> deleteUserSafely(@PathVariable String userId,
                                                                HttpServletRequest request) {
        HttpSession session = request.getSession(false);
        if (session == null || session.getAttribute("AUTHENTICATED_USER") == null) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .body(Map.of("error", "No autenticado: no existe una sesión activa"));
        }

        Object rolesAttr = session.getAttribute("USER_ROLES");
        if (!(rolesAttr instanceof Set<?> roles) || !roles.contains("ROLE_ADMIN")) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN)
                    .body(Map.of("error", "Acceso denegado: la sesión actual no posee el rol ROLE_ADMIN"));
        }

        String currentUser = (String) session.getAttribute("AUTHENTICATED_USER");
        Map<String, Object> result = new HashMap<>();
        result.put("status", "deleted");
        result.put("deletedUserId", userId);
        result.put("authorizedUser", currentUser);
        result.put("sessionRoles", roles);
        result.put("requestedByIp", request.getRemoteAddr());
        return ResponseEntity.ok(result);
    }

    // 5. CORREGIDO: Protección contra XXE (CWE-611)
    // Se deshabilitan completamente los DOCTYPE y entidades externas en DocumentBuilderFactory
    @PostMapping(value = "/xml/parse", consumes = MediaType.APPLICATION_XML_VALUE)
    public ResponseEntity<String> parseXmlSafely(@RequestBody String xmlPayload) {
        try {
            DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
            dbf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            dbf.setFeature("http://xml.org/sax/features/external-general-entities", false);
            dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
            dbf.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false);
            dbf.setXIncludeAware(false);
            dbf.setExpandEntityReferences(false);

            DocumentBuilder db = dbf.newDocumentBuilder();
            Document doc = db.parse(new InputSource(new StringReader(xmlPayload)));

            String rootContent = doc.getDocumentElement().getTextContent();
            return ResponseEntity.ok("Contenido procesado de forma segura: " + rootContent);
        } catch (Exception e) {
            return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                    .body("XML rechazado por política de seguridad: " + e.getMessage());
        }
    }
}
