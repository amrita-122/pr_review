from app.users import find_user


def notify(user_id, text):
    user = find_user(user_id)
    print(user.email, text)
    return True
