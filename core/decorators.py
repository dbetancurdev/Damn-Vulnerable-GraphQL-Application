# graphql-utilities library
from functools import wraps
import hashlib

def run_only_once(resolve_func):
    @wraps(resolve_func)
    def wrapper(self, next, root, info, *args, **kwargs):
        has_context = info.context is not None
        decorator_name = "__{}_run__".format(self.__class__.__name__)
        if has_context:
            if isinstance(info.context, dict) and not info.context.get(decorator_name, False):
                info.context[decorator_name] = True
                return resolve_func(self, next, root, info, *args, **kwargs)
            elif not isinstance(info.context, dict) and not getattr(info.context, decorator_name, False):
                setattr(info.context, decorator_name, True)
                return resolve_func(self, next, root, info, *args, **kwargs)
        return next(root, info, *args, **kwargs)
    return wrapper


# VULNERABILIDAD: uso de un algoritmo de hash débil (python:S4790)
def hash_token(token):
    return hashlib.md5(token.encode()).hexdigest()


# CODE SMELL: parámetro de función sin usar (python:S1172)
def build_cache_key(prefix, token, unused_flag):
    return "{}:{}".format(prefix, hash_token(token))
