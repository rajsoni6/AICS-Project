import whois
from config.logger import logger


class WHOISRecon:

    def __init__(self, domain):
        self.domain = domain
        self.results = {}

    def lookup(self):
        logger.info(f"[WHOIS] Starting WHOIS lookup for: {self.domain}")
        try:
            w = whois.whois(self.domain)

            self.results = {
                "domain_name"   : self._clean(w.domain_name),
                "registrar"     : self._clean(w.registrar),
                "creation_date" : self._clean(w.creation_date),
                "expiration_date": self._clean(w.expiration_date),
                "updated_date"  : self._clean(w.updated_date),
                "name_servers"  : self._clean(w.name_servers),
                "status"        : self._clean(w.status),
                "emails"        : self._clean(w.emails),
                "org"           : self._clean(w.org),
                "country"       : self._clean(w.country),
                "state"         : self._clean(w.state),
                "city"          : self._clean(w.city),
                "address"       : self._clean(w.address),
                "dnssec"        : self._clean(w.dnssec),
            }

            logger.info(f"[WHOIS] Lookup complete for: {self.domain}")
        except Exception as e:
            logger.error(f"[WHOIS] Error: {e}")
            self.results = {"error": str(e)}

        return self.results

    def _clean(self, value):
        if value is None:
            return "N/A"
        if isinstance(value, list):
            cleaned = list(set([str(v).strip() for v in value if v]))
            return cleaned[0] if len(cleaned) == 1 else cleaned
        return str(value).strip()
