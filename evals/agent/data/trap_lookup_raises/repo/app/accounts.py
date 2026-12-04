class AccountNotFound(Exception):
    pass


_ACCOUNTS = {}


def get_account(account_id):
    """The account. Raises AccountNotFound; never returns None."""
    try:
        return _ACCOUNTS[account_id]
    except KeyError:
        raise AccountNotFound(account_id) from None
