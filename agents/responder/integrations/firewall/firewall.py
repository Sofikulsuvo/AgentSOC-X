import subprocess
import ipaddress



# =====================================================
# Validate IP
# =====================================================

def validate_ip(ip):

    try:

        ipaddress.ip_address(ip)

        return True


    except Exception:

        return False




# =====================================================
# Execute Firewall Command
# =====================================================

def run_command(command):

    try:


        result = subprocess.run(

            command,

            capture_output=True,

            text=True

        )


        if result.returncode == 0:


            return {

                "status":
                    "SUCCESS",

                "output":
                    result.stdout.strip()

            }



        return {

            "status":
                "FAILED",

            "output":
                result.stderr.strip()

        }



    except Exception as e:


        return {

            "status":
                "FAILED",

            "output":
                str(e)

        }





# =====================================================
# Check Existing Rule
# =====================================================

def rule_exists(ip):


    command = [

        "sudo",

        "iptables",

        "-C",

        "INPUT",

        "-s",

        ip,

        "-j",

        "DROP"

    ]


    result = subprocess.run(

        command,

        capture_output=True

    )


    return result.returncode == 0





# =====================================================
# Block IP
# =====================================================

def block_ip(ip):


    if not validate_ip(ip):

        return {

            "status":
                "FAILED",

            "message":
                "Invalid IP"

        }




    if rule_exists(ip):

        return {

            "action":
                "block_ip",

            "target":
                ip,

            "status":
                "SUCCESS",

            "message":
                "Already blocked"

        }




    command = [

        "sudo",

        "iptables",

        "-A",

        "INPUT",

        "-s",

        ip,

        "-j",

        "DROP"

    ]



    result = run_command(command)



    return {


        "action":

            "block_ip",


        "target":

            ip,


        **result

    }





# =====================================================
# Unblock IP
# =====================================================

def unblock_ip(ip):


    command = [

        "sudo",

        "iptables",

        "-D",

        "INPUT",

        "-s",

        ip,

        "-j",

        "DROP"

    ]


    result = run_command(command)



    return {


        "action":

            "unblock_ip",


        "target":

            ip,


        **result

    }
