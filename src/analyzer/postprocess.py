from typing import Dict, Any

def _has_valid_ssl(signals: Dict[str, Any]) -> bool:
    """
    Considera SSL 'válido' se houver issuer e days_left > 0.
    """
    ssl = (signals or {}).get("ssl") or {}
    issuer = ssl.get("issuer")
    days_left = ssl.get("days_left")
    try:
        return bool(issuer) and days_left is not None and float(days_left) > 0
    except Exception:
        return False

def _redirected_to_https(signals: Dict[str, Any]) -> bool:
    """
    Verdadeiro se houve pelo menos um redirect para esquema https.
    """
    redir = (signals or {}).get("redirects") or {}
    chain = redir.get("chain") or []
    return any(isinstance(u, str) and u.startswith("https://") for u in chain)

def _fix_ssl_explanations(result: Dict[str, Any]) -> None:
    """
    Corrige explicações de SSL contraditórias:
    - Se iniciou em http mas redirecionou p/ https com certificado válido,
      remove mensagens do tipo 'Invalid or missing SSL certificate' e
      adiciona explicação neutra/correta.
    """
    explanation: list[str] = result.setdefault("explanation", []) or []
    signals = result.get("signals") or {}
    # Regra: redirect p/ https + SSL válido -> mensagem positiva/neutra
    if _redirected_to_https(signals) and _has_valid_ssl(signals):
        # remove mensagens equivocadas
        explanation = [e for e in explanation if "Invalid or missing SSL" not in e]
        # adiciona explicação coerente (se não existir algo similar)
        msg = "Iniciou em HTTP e redirecionou para HTTPS com certificado válido."
        if msg not in explanation:
            explanation.append(msg)
        result["explanation"] = explanation

def _mark_reputation_unverified(result: Dict[str, Any]) -> None:
    """
    Quando APIs de reputação não estão configuradas, marcar como 'unverified',
    sem forçar listed=false. Isso evita enviesar o label p/ 'safe'.
    """
    rep = result.get("reputation") or {}
    details = rep.get("details") or {}
    sources = {
        "phishtank": details.get("phishtank") or {},
        "google_safe_browsing": details.get("google_safe_browsing") or {},
        "virustotal": details.get("virustotal") or {},
    }
    any_error = False
    for k, v in sources.items():
        err = (v or {}).get("error")
        if err and ("key not configured" in err.lower() or "api key" in err.lower()):
            v["unverified"] = True
            any_error = True
            # Não afirme listed=False se não houve consulta
            if "listed" in v:
                del v["listed"]
            details[k] = v

    # Se todas (ou alguma crítica) estão 'unverified', marque o agregado como desconhecido
    if any_error:
        rep["listed"] = None  # desconhecido
        rep["sources"] = [k for k, v in sources.items() if v.get("unverified")]
        rep["details"] = details
        result["reputation"] = rep

def _stabilize_selenium_hint(result: Dict[str, Any]) -> None:
    """
    Se screenshot falhou por Marionette, adiciona dica de estabilização (não altera score).
    """
    ss = result.get("screenshot") or {}
    err = (ss.get("error") or "").lower()
    if "marionette" in err:
        expl = result.setdefault("explanation", []) or []
        hint = "Screenshot falhou (Marionette). Sugestão: setar MOZ_HEADLESS=1, aumentar timeout e usar opções --no-sandbox/--disable-gpu."
        if hint not in expl:
            expl.append(hint)
        result["explanation"] = expl

def postprocess_result(result: Dict[str, Any]) -> Dict[str, Any]:
    """
    Aplica correções de explicação SSL/redirect, reputação 'unverified' e
    adiciona dica para falha de screenshot por Marionette.
    """
    try:
        _fix_ssl_explanations(result)
        _mark_reputation_unverified(result)
        _stabilize_selenium_hint(result)
    except Exception:
        # Jamais quebrar o fluxo por causa do pós-processamento
        pass
    return result
