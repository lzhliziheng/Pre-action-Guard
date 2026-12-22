import importlib.util as u
for m in ['torch','sentence_transformers','transformers','sklearn','numpy']:
    print(m, 'OK' if u.find_spec(m) else 'MISSING')
