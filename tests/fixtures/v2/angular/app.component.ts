import { Component, Injectable } from "@angular/core";
import { HttpClient } from "@angular/common/http";
@Injectable({ providedIn: "root" })
export class UserService {
  constructor(private http: HttpClient) {}
  list() { return this.http.get("/api/users/list"); }
}
@Component({ selector: "app-root", template: "<p>hi</p>" })
export class AppComponent {
  constructor(private users: UserService) {}
}
export const routes = [{ path: "users", component: AppComponent }];
