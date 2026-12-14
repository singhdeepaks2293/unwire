package main

import ("net/http"; "os")
func main() {
    _ = os.Getenv("PORT")
    http.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {})
    http.ListenAndServe(":8080", nil)
}
