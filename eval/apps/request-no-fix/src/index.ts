import request from "request";

export function fetchPage(url: string): Promise<string> {
  return new Promise((resolve, reject) => {
    request(url, (error, _response, body) => (error ? reject(error) : resolve(body)));
  });
}

if (process.argv[2]) console.log(await fetchPage(process.argv[2]));
