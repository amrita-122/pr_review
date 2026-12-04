from app.users import find_user


def notify(user_id, text):
    user = find_user(user_id)
    send(user.email, text)
    return True


def send(address, text):
    print(address, text)
