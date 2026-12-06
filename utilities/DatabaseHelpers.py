"""Database models and helpers for Lepus.

SQLite is the single source of truth for findings. CSV files remain as
human-friendly exports, but no module depends on another module's CSV side
effect any more.
"""

import os
from sqlalchemy.orm import sessionmaker, scoped_session, declarative_base
from sqlalchemy import Column, String, Integer, Boolean, create_engine

Base = declarative_base()


class Record(Base):
    __tablename__ = "records"
    domain = Column(String(100), primary_key=True)
    type = Column(String(10), primary_key=True)
    value = Column(String(1000), primary_key=True)
    timestamp = Column(Integer, nullable=False)


class Wildcard(Base):
    __tablename__ = "wildcards"
    subdomain = Column(String(100), primary_key=True)
    domain = Column(String(100), primary_key=True)
    address = Column(String(40), primary_key=True)
    timestamp = Column(Integer, nullable=False)


class Resolution(Base):
    __tablename__ = "resolutions"
    subdomain = Column(String(100), primary_key=True)
    domain = Column(String(100), primary_key=True)
    address = Column(String(40), primary_key=True)
    isWildcard = Column(Boolean, nullable=False)
    source = Column(String(20), nullable=False)
    timestamp = Column(Integer, nullable=False)


class Unresolved(Base):
    __tablename__ = "unresolved"
    subdomain = Column(String(100), primary_key=True)
    domain = Column(String(100), primary_key=True)
    timestamp = Column(Integer, nullable=False)


class ASN(Base):
    __tablename__ = "asn"
    domain = Column(String(100), primary_key=True)
    id = Column(Integer, primary_key=True)
    prefix = Column(String(50), primary_key=True)
    description = Column(String(200), nullable=False)
    timestamp = Column(Integer, nullable=False)


class Network(Base):
    __tablename__ = "networks"
    domain = Column(String(100), primary_key=True)
    cidr = Column(String(50), primary_key=True)
    identifier = Column(String(200), nullable=False)
    country = Column(String(10), nullable=False)
    timestamp = Column(Integer, nullable=False)


class OpenPort(Base):
    __tablename__ = "open_ports"
    domain = Column(String(100), primary_key=True)
    address = Column(String(40), primary_key=True)
    port = Column(Integer, primary_key=True)
    isSSL = Column(Boolean, nullable=False)
    timestamp = Column(Integer, nullable=False)


class URL(Base):
    __tablename__ = "urls"
    url = Column(String(100), primary_key=True)
    domain = Column(String(100), nullable=False)
    timestamp = Column(Integer, nullable=False)


class Takeover(Base):
    __tablename__ = "takeovers"
    subdomain = Column(String(100), primary_key=True)
    domain = Column(String(100), primary_key=True)
    provider = Column(String(30), nullable=False)
    signature = Column(String(100), nullable=False)
    timestamp = Column(Integer, nullable=False)


class Technology(Base):
    __tablename__ = "technologies"
    subdomain = Column(String(100), primary_key=True)
    domain = Column(String(100), primary_key=True)
    technology = Column(String(100), primary_key=True)
    timestamp = Column(Integer, nullable=False)


class SensitiveFile(Base):
    __tablename__ = "sensitive_files"
    subdomain = Column(String(100), primary_key=True)
    domain = Column(String(100), primary_key=True)
    url = Column(String(200), primary_key=True)
    timestamp = Column(Integer, nullable=False)


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"
    subdomain = Column(String(100), primary_key=True)
    domain = Column(String(100), primary_key=True)
    url = Column(String(200), primary_key=True)
    timestamp = Column(Integer, nullable=False)
    # Added in 3.7.0 - additive migration keeps 3.6.x databases working.
    severity = Column(String(30), nullable=False, default="unknown")
    template_id = Column(String(100), nullable=False, default="")
    cve = Column(String(50), nullable=False, default="")


class ScanSnapshot(Base):
    __tablename__ = "scan_snapshots"
    domain = Column(String(100), primary_key=True)
    scan_timestamp = Column(Integer, primary_key=True)
    resolved_count = Column(Integer, default=0)
    unresolved_count = Column(Integer, default=0)
    open_port_count = Column(Integer, default=0)
    takeover_count = Column(Integer, default=0)


class ScanFinding(Base):
    """One finding observed during one scan - powers real set-based diffs."""

    __tablename__ = "scan_findings"
    domain = Column(String(100), primary_key=True)
    scan_timestamp = Column(Integer, primary_key=True)
    kind = Column(String(30), primary_key=True)
    value = Column(String(1000), primary_key=True)


engine = None
Session = None


def _add_column_if_missing(target_engine, table_name, column_name, column_ddl):
    """Additively migrate an existing database without touching existing rows."""
    with target_engine.begin() as connection:
        columns = {row[1] for row in connection.exec_driver_sql(
            f"PRAGMA table_info({table_name})"
        )}
        if column_name not in columns:
            connection.exec_driver_sql(
                f"ALTER TABLE {table_name} ADD COLUMN {column_name} {column_ddl}"
            )


def init():
    global engine, Session
    if os.path.exists("findings.sqlite"):
        os.rename("findings.sqlite", "lepusdb.sqlite")

    engine = create_engine("sqlite:///lepusdb.sqlite", pool_pre_ping=True)
    Base.metadata.create_all(engine)
    _add_column_if_missing(engine, "vulnerabilities", "severity", "VARCHAR(30) DEFAULT 'unknown' NOT NULL")
    _add_column_if_missing(engine, "vulnerabilities", "template_id", "VARCHAR(100) DEFAULT '' NOT NULL")
    _add_column_if_missing(engine, "vulnerabilities", "cve", "VARCHAR(50) DEFAULT '' NOT NULL")
    Base.metadata.bind = engine
    Session = scoped_session(sessionmaker(bind=engine))
    return Session()


def get_session():
    return Session()


def normalize_subdomain(hostname, domain):
    """Return the subdomain prefix stored in the DB for a full hostname."""
    host = (hostname or "").strip().lower().rstrip(".")
    domain = (domain or "").strip().lower().rstrip(".")
    if not host or host == "@" or host == domain:
        return ""
    suffix = "." + domain
    if domain and host.endswith(suffix):
        return host[:-len(suffix)]
    return host


def full_hostname(subdomain, domain):
    """Inverse of normalize_subdomain, used by reports."""
    if not subdomain or subdomain == "@":
        return domain
    if subdomain.endswith("." + domain):
        return subdomain
    return f"{subdomain}.{domain}"


def getResolvedSubdomains(db, domain):
    return [full_hostname(r.subdomain, domain) for r in db.query(Resolution).filter(
        Resolution.domain == domain, Resolution.isWildcard == False  # noqa: E712
    ).all()]


def getAllFindings(db, domain):
    findings = {
        "resolved_subdomains": [],
        "unresolved_subdomains": [],
        "open_ports": [],
        "asns": [],
        "networks": [],
        "takeovers": [],
        "technologies": [],
        "sensitive_files": [],
        "vulnerabilities": [],
        "urls": [],
    }

    for r in db.query(Resolution).filter(Resolution.domain == domain).all():
        findings["resolved_subdomains"].append({
            "subdomain": full_hostname(r.subdomain, domain),
            "address": r.address,
            "isWildcard": r.isWildcard,
            "source": r.source,
        })

    for u in db.query(Unresolved).filter(Unresolved.domain == domain).all():
        findings["unresolved_subdomains"].append({
            "subdomain": full_hostname(u.subdomain, domain),
        })

    for op in db.query(OpenPort).filter(OpenPort.domain == domain).all():
        findings["open_ports"].append({
            "address": op.address, "port": op.port, "isSSL": op.isSSL,
        })

    for a in db.query(ASN).filter(ASN.domain == domain).all():
        findings["asns"].append({
            "id": a.id, "prefix": a.prefix, "description": a.description,
        })

    for n in db.query(Network).filter(Network.domain == domain).all():
        findings["networks"].append({
            "cidr": n.cidr, "identifier": n.identifier, "country": n.country,
        })

    for t in db.query(Takeover).filter(Takeover.domain == domain).all():
        findings["takeovers"].append({
            "subdomain": full_hostname(t.subdomain, domain),
            "provider": t.provider, "signature": t.signature,
        })

    for tech in db.query(Technology).filter(Technology.domain == domain).all():
        findings["technologies"].append({
            "subdomain": full_hostname(tech.subdomain, domain),
            "technology": tech.technology,
        })

    for sf in db.query(SensitiveFile).filter(SensitiveFile.domain == domain).all():
        findings["sensitive_files"].append({
            "subdomain": full_hostname(sf.subdomain, domain), "url": sf.url,
        })

    for vuln in db.query(Vulnerability).filter(Vulnerability.domain == domain).all():
        findings["vulnerabilities"].append({
            "subdomain": full_hostname(vuln.subdomain, domain),
            "url": vuln.url,
            "severity": vuln.severity or "unknown",
            "template_id": vuln.template_id or "",
            "cve": vuln.cve or "",
        })

    for u in db.query(URL).filter(URL.domain == domain).all():
        findings["urls"].append({"url": u.url, "domain": u.domain})

    return findings
