def filter_urls(urls, domain):
    clean = []
    for u in urls:
        if domain in u and not any(x in u for x in ["google","youtube","fonts","cdn"]):
            clean.append(u)
    return list(set(clean))