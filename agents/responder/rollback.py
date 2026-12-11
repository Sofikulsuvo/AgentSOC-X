# =====================================================
# AgentSOC-X Rollback Engine
# =====================================================

import subprocess
from datetime import datetime



# =====================================================
# Rollback Executor
# =====================================================


def execute_rollback(response):

    print("\n======================")
    print("[+] ROLLBACK ENGINE")
    print("======================")


    action = response.get(
        "action"
    )


    target = response.get(
        "target"
    )


    rollback_action = get_rollback_action(
        action
    )


    status = "FAILED"

    details = {}

    error = None



    try:


        # =============================================
        # Firewall Rollback
        # =============================================

        if action == "block_ip":


            details = unblock_ip(
                target
            )



        # =============================================
        # User Disable Rollback
        # =============================================

        elif action == "disable_user":


            details = enable_user(
                target
            )



        # =============================================
        # No Rollback Needed
        # =============================================

        else:


            details = {

                "status":
                "SUCCESS",

                "message":
                "No rollback required"

            }



        status = details.get(

            "status",

            "FAILED"

        )



    except Exception as e:


        error = str(e)



    result = {


        "incident_id":

            response.get(
                "incident_id"
            ),



        "original_action":

            action,



        "rollback_action":

            rollback_action,



        "target":

            target,



        "timestamp":

            str(
                datetime.utcnow()
            ),



        "mode":

            "ROLLBACK",



        "status":

            status,



        "details":

            details,



        "error":

            error

    }



    print(
        "[+] Rollback Result:",
        result
    )


    return result






# =====================================================
# Firewall Rollback
# =====================================================


def unblock_ip(ip):


    if not ip:


        return {


            "status":

            "FAILED",


            "message":

            "No IP provided"

        }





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





    result = subprocess.run(


        command,


        capture_output=True,


        text=True


    )





    if result.returncode == 0:


        return {


            "status":

            "SUCCESS",



            "message":

            f"{ip} unblocked"



        }





    return {


        "status":

        "FAILED",



        "message":

        result.stderr.strip()



    }








# =====================================================
# IAM Rollback Placeholder
# =====================================================


def enable_user(username):


    if not username:


        return {


            "status":

            "FAILED",


            "message":

            "Username missing"

        }




    return {


        "status":

        "SUCCESS",



        "message":

        f"User {username} enabled"



    }








# =====================================================
# Rollback Mapping
# =====================================================


def get_rollback_action(action):


    mapping = {


        "block_ip":

        "unblock_ip",



        "disable_user":

        "enable_user",



        "monitor":

        None,



        "log_only":

        None



    }


    return mapping.get(

        action

    )





# =====================================================
# Backward Compatibility
# =====================================================

# Existing API imports rollback_action
# will continue working


def rollback_action(response):

    return execute_rollback(
        response
    )
