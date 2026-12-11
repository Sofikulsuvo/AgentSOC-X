import os
import ipaddress
import requests


from dotenv import load_dotenv



# =====================================================
# Environment
# =====================================================


BASE_DIR = os.path.abspath(

    os.path.join(

        os.path.dirname(__file__),

        "../../../"

    )

)


ENV_PATH = os.path.join(

    BASE_DIR,

    ".env"

)



load_dotenv(

    ENV_PATH

)





VT_API_KEY = os.getenv(

    "VT_API_KEY"

)



ABUSE_API_KEY = os.getenv(

    "ABUSE_API_KEY"

)






# =====================================================
# IP Validation
# =====================================================


def valid_ip(ip):


    try:

        ipaddress.ip_address(ip)

        return True


    except ValueError:

        return False






# =====================================================
# VirusTotal
# =====================================================


def lookup_virustotal(ip):


    if not ip:


        return {

            "source":
            "VirusTotal",

            "status":
            "skipped",

            "reason":
            "No source IP"

        }





    if not valid_ip(ip):


        return {

            "source":
            "VirusTotal",

            "status":
            "invalid IP"

        }






    if not VT_API_KEY:


        return {

            "source":
            "VirusTotal",

            "status":
            "API key missing"

        }






    try:


        url = (

            f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"

        )



        response = requests.get(

            url,

            headers={

                "x-apikey":
                VT_API_KEY

            },

            timeout=10

        )




        if response.status_code != 200:


            return {


                "source":
                "VirusTotal",


                "error":
                response.status_code

            }




        stats = (

            response
            .json()
            .get("data", {})
            .get("attributes", {})
            .get("last_analysis_stats", {})

        )



        return {


            "source":
            "VirusTotal",



            "malicious":
            stats.get(
                "malicious",
                0
            ),



            "suspicious":
            stats.get(
                "suspicious",
                0
            ),



            "harmless":
            stats.get(
                "harmless",
                0
            ),



            "undetected":
            stats.get(
                "undetected",
                0
            )

        }




    except Exception as e:


        return {


            "source":
            "VirusTotal",


            "error":
            str(e)

        }








# =====================================================
# AbuseIPDB
# =====================================================


def lookup_abuseipdb(ip):


    if not ip:


        return {


            "source":
            "AbuseIPDB",


            "status":
            "skipped",


            "reason":
            "No source IP"

        }





    if not valid_ip(ip):


        return {


            "source":
            "AbuseIPDB",


            "status":
            "invalid IP"

        }





    if not ABUSE_API_KEY:


        return {


            "source":
            "AbuseIPDB",


            "status":
            "API key missing"

        }






    try:


        response = requests.get(


            "https://api.abuseipdb.com/api/v2/check",


            headers={


                "Key":
                ABUSE_API_KEY,


                "Accept":
                "application/json"


            },


            params={


                "ipAddress":
                ip,


                "maxAgeInDays":
                90


            },


            timeout=10


        )






        if response.status_code != 200:


            return {


                "source":
                "AbuseIPDB",


                "error":
                response.status_code

            }





        data = response.json().get(

            "data",

            {}

        )




        return {


            "source":
            "AbuseIPDB",



            "abuse_score":
            data.get(

                "abuseConfidenceScore",

                0

            ),



            "country":
            data.get(

                "countryCode"

            ),



            "isp":
            data.get(

                "isp"

            ),



            "domain":
            data.get(

                "domain"

            )

        }






    except Exception as e:


        return {


            "source":
            "AbuseIPDB",


            "error":
            str(e)

        }









# =====================================================
# Unified Threat Enrichment
# =====================================================


def enrich_ip(ip):


    if not ip:


        return {


            "ip":
            None,


            "status":
            "skipped",


            "reason":
            "No source IP"

        }





    return {


        "ip":
        ip,



        "virustotal":
        lookup_virustotal(ip),



        "abuseipdb":
        lookup_abuseipdb(ip)

    }
