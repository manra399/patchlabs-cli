from openai import OpenAI

client = OpenAI()
resp = client.responses.create(model="o3", input="hello")
