import { Router } from "express";
import { getUserProfile, renewToken } from "./user.service.js";
import { successResponse } from "../../common/Responses/responses.js";
import { authentication } from "../../middleware/authentication.middleware.js";
import { authorization } from "../../middleware/authorization.middleware.js";
import { roleEnum } from "../../common/enums/user.enums.js";
import { tokenType } from "../../common/enums/token.enums.js";

const userRouter = Router();

userRouter.get("/profile", (req, res) => {
  res.json({ message: "user profile" });
});
userRouter.get(
  "/userProfile",
  authentication(),
  authorization([roleEnum.USER]),
  async (req, res) => {
    const result = await getUserProfile(req.user);
    return successResponse(res, result, 201);
  },
);
userRouter.post(
  "/renewToken",
  authentication(tokenType.REFRESH),
  async (req, res) => {
    const result = await renewToken(req.user);
    return successResponse(res, result, 201);
  },
);

export default userRouter;
