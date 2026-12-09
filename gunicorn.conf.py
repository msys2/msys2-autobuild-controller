def post_worker_init(_worker):
    from flask_app import start_scheduler

    start_scheduler()
