
import os
import certifi
import dns.resolver
from pymongo import MongoClient
from dotenv import load_dotenv

load_dotenv()

# Fix for Windows dnspython bug where nameservers is empty (common on mobile tethering/hotspots/NDIS)
try:
    resolver = dns.resolver.get_default_resolver()
    if not resolver.nameservers:
        nameservers = []
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters") as key:
                dhcp_ns, _ = winreg.QueryValueEx(key, "DhcpNameServer")
                if dhcp_ns:
                    nameservers.extend(dhcp_ns.split())
        except Exception:
            pass

        for dns_ip in ["8.8.8.8", "1.1.1.1", "8.8.4.4"]:
            if dns_ip not in nameservers:
                nameservers.append(dns_ip)

        resolver.nameservers = nameservers
except Exception:
    pass

MONGO_URI = os.getenv("MONGO_URI")

if not MONGO_URI:
    raise ValueError("MONGO_URI is missing from the .env file")


def create_mongo_client():
    # Attempt 1: certifi CA bundle (standard) with explicit TLS
    try:
        c = MongoClient(
            MONGO_URI,
            serverSelectionTimeoutMS=10000,
            connectTimeoutMS=10000,
            socketTimeoutMS=20000,
            tls=True,
            tlsCAFile=certifi.where(),
            retryWrites=True,
            w="majority",
            appName="campverse-demo",
        )
        c.admin.command("ping")
        print("MongoDB Atlas connected successfully.")
        return c
    except Exception:
        pass

    # Attempt 2: relaxed TLS (dev fallback)
    try:
        c = MongoClient(
            MONGO_URI,
            serverSelectionTimeoutMS=10000,
            connectTimeoutMS=10000,
            socketTimeoutMS=20000,
            tls=True,
            tlsAllowInvalidCertificates=True,
            retryWrites=True,
            w="majority",
            appName="campverse-demo",
        )
        c.admin.command("ping")
        print("MongoDB Atlas connected (relaxed TLS).")
        return c
    except Exception as e:
        print("")
        print("=" * 65)
        print("MongoDB Atlas Connection FAILED.")
        print("")
        print("Root cause: Your current IP is likely NOT whitelisted in Atlas.")
        print("TLSV1_ALERT_INTERNAL_ERROR = Atlas is rejecting your IP.")
        print("")
        print("Fix (one time only):")
        print(" 1. Go to cloud.mongodb.com")
        print(" 2. Security -> Network Access -> Add IP Address")
        print(" 3. Enter 0.0.0.0/0 -> Confirm")
        print("    This allows ALL IPs permanently.")
        print(" 4. Confirm user 'gowthamkr89851_db_user' exists with password")
        print("    and has readWrite on the 'college_events' database.")
        print("=" * 65)
        print("")
        raise


client = create_mongo_client()
database = client["college_events"]
