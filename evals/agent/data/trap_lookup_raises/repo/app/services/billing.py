from app.accounts import get_account


def charge(account_id, cents):
    account = get_account(account_id)
    account.balance -= cents
    return account.balance
