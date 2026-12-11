from queue import Queue, Empty


# =====================================================
# AgentSOC-X Alert Queue
# =====================================================
#
# Incoming Wazuh alerts wait here.
# Worker consumes one alert at a time.
#
# =====================================================


alert_queue = Queue(
    maxsize=1000
)





# =====================================================
# Add Alert
# =====================================================


def enqueue_alert(alert):

    print(
        "[QUEUE] Alert added"
    )


    alert_queue.put(
        alert
    )



    print(
        "[QUEUE] Size:",
        alert_queue.qsize()
    )





# =====================================================
# Get Next Alert
# =====================================================


def get_alert(timeout=None):


    try:

        alert = alert_queue.get(
            timeout=timeout
        )


        return alert



    except Empty:


        return None






# =====================================================
# Mark Task Complete
# =====================================================


def task_done():

    alert_queue.task_done()






# =====================================================
# Queue Status
# =====================================================


def queue_size():

    return alert_queue.qsize()





def queue_empty():

    return alert_queue.empty()
