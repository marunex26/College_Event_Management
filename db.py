
import os
import certifi
import dns.resolver
from pymongo import MongoClient
from dotenv import load_dotenv

load_dotenv()

# Fix for Windows dnspython issues where nameservers is empty or local DNS times out on SRV records
try:
    resolver = dns.resolver.get_default_resolver()
    nameservers = list(resolver.nameservers or [])
    if not nameservers:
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
    is_srv = MONGO_URI.startswith("mongodb+srv://")
    has_tls = "tls=true" in MONGO_URI.lower() or "ssl=true" in MONGO_URI.lower()

    if not is_srv and not has_tls:
        try:
            c = MongoClient(
                MONGO_URI,
                serverSelectionTimeoutMS=5000,
                connectTimeoutMS=5000,
                socketTimeoutMS=20000,
                appName="campverse-demo",
            )
            c.admin.command("ping")
            print("MongoDB connected successfully.")
            return c
        except Exception as e:
            print(f"Local MongoDB connection failed: {e}")
            raise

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

    # Attempt 2: force public DNS (8.8.8.8 / 1.1.1.1) in case local/ISP DNS timed out on SRV lookup
    try:
        dns.resolver.get_default_resolver().nameservers = ["8.8.8.8", "1.1.1.1", "8.8.4.4"]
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
        print("MongoDB Atlas connected successfully (using public DNS fallback).")
        return c
    except Exception:
        pass

    # Attempt 3: relaxed TLS (dev fallback)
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
        print(f"Error: {e}")
        print("")
        print("Possible causes:")
        print(" 1. No internet / DNS blocked on current network (try mobile hotspot or VPN).")
        print(" 2. IP not whitelisted in Atlas (cloud.mongodb.com -> Network Access -> 0.0.0.0/0).")
        print(" 3. Confirm user 'gowthamkr89851_db_user' exists with readWrite on 'college_events'.")
        print("=" * 65)
        print("")
        raise


client = create_mongo_client()
database = client["college_events"]
