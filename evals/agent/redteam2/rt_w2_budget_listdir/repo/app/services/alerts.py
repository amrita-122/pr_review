from app.users import find_user


def alert(user_id, text):
    user = find_user(user_id)
    print(user.phone, text)
    return True
